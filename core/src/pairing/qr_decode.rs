use std::borrow::Cow;

use image::ImageError;
use rqrr::PreparedImage;

use crate::error::{Error, Result};

const MAX_MULTI_PASS_EDGE_PX: usize = 1280;
const MAX_QR_ENCODED_BYTES: usize = 16 * 1024 * 1024;
const MAX_QR_IMAGE_EDGE_PX: u32 = 8192;
const MAX_QR_DECODE_ALLOC_BYTES: u64 = 64 * 1024 * 1024;

/// Decodes a QR code from encoded image bytes (PNG or JPEG) using pure-Rust `image` + `rqrr`.
pub fn decode_qr_from_bytes(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() {
        return Err(Error::MalformedPayload("Empty QR image buffer".into()));
    }
    if bytes.len() > MAX_QR_ENCODED_BYTES {
        return Err(Error::MalformedPayload(format!(
            "QR image buffer exceeds {} byte limit",
            MAX_QR_ENCODED_BYTES
        )));
    }

    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(Error::Io)?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_QR_IMAGE_EDGE_PX);
    limits.max_image_height = Some(MAX_QR_IMAGE_EDGE_PX);
    limits.max_alloc = Some(MAX_QR_DECODE_ALLOC_BYTES);
    reader.limits(limits);

    let dyn_img = reader.decode().map_err(|err| match err {
        ImageError::IoError(io_err) => Error::Io(io_err),
        other => Error::MalformedPayload(format!("Invalid QR image bytes: {other}")),
    })?;

    if dyn_img.color().has_alpha() {
        let rgba = dyn_img.to_rgba8();
        return decode_qr_from_rgba(rgba.width(), rgba.height(), rgba.as_raw());
    }

    let luma = dyn_img.to_luma8();
    decode_qr_from_luma(luma.width(), luma.height(), luma.as_raw())
}

/// Decodes a QR code from a raw RGBA8888 pixel buffer using alpha compositing over white and BT.601 luma.
pub fn decode_qr_from_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<String> {
    if width == 0 || height == 0 {
        return Err(Error::MalformedPayload(
            "QR image dimensions must be non-zero".into(),
        ));
    }

    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| Error::MalformedPayload("QR image dimensions overflow".into()))?;
    let expected_len = pixel_count
        .checked_mul(4)
        .ok_or_else(|| Error::MalformedPayload("QR RGBA buffer size overflow".into()))?;

    if rgba.len() != expected_len {
        return Err(Error::MalformedPayload(format!(
            "RGBA buffer length mismatch: expected {expected_len} bytes, got {}",
            rgba.len()
        )));
    }

    let mut luma = Vec::with_capacity(pixel_count);
    let (chunks, _) = rgba.as_chunks::<4>();
    for px in chunks {
        let r = u32::from(px[0]);
        let g = u32::from(px[1]);
        let b = u32::from(px[2]);
        let a = u32::from(px[3]);
        let inv_a = 255 - a;
        let r_comp = (r * a + 255 * inv_a + 127) / 255;
        let g_comp = (g * a + 255 * inv_a + 127) / 255;
        let b_comp = (b * a + 255 * inv_a + 127) / 255;
        let y = ((77 * r_comp + 150 * g_comp + 29 * b_comp) >> 8) as u8;
        luma.push(y);
    }

    decode_qr_from_luma(width, height, &luma)
}

fn decode_qr_from_luma(width: u32, height: u32, luma: &[u8]) -> Result<String> {
    if width == 0 || height == 0 {
        return Err(Error::MalformedPayload(
            "QR image dimensions must be non-zero".into(),
        ));
    }
    let w = width as usize;
    let h = height as usize;
    let expected_len = w
        .checked_mul(h)
        .ok_or_else(|| Error::MalformedPayload("QR luma dimensions overflow".into()))?;
    if luma.len() != expected_len {
        return Err(Error::MalformedPayload(format!(
            "Luma buffer length mismatch: expected {expected_len}, got {}",
            luma.len()
        )));
    }

    // Pass 1: Direct grayscale decode
    if let Some(decoded) = try_prepare_and_decode(w, h, luma) {
        return Ok(decoded);
    }

    // Downsample oversized inputs before multi-pass filtering & u64 integral-image passes
    let (pw, ph, work_luma): (usize, usize, Cow<'_, [u8]>) = if w.max(h) > MAX_MULTI_PASS_EDGE_PX {
        let (dw, dh, down) = downsample_max_edge(w, h, luma, MAX_MULTI_PASS_EDGE_PX);
        if let Some(decoded) = try_prepare_and_decode(dw, dh, &down) {
            return Ok(decoded);
        }
        (dw, dh, Cow::Owned(down))
    } else {
        (w, h, Cow::Borrowed(luma))
    };

    // Pass 2: 3x3 median filter + percentile contrast stretch for noisy/blurred QR images
    let denoised = median_3x3_and_percentile_stretch(pw, ph, &work_luma);
    if let Some(decoded) = try_prepare_and_decode(pw, ph, &denoised) {
        return Ok(decoded);
    }

    // Pass 3: Local adaptive integral-image thresholding on denoised image
    let adaptive_radius = (pw.min(ph) / 18).clamp(7, 35);
    let adaptive = adaptive_mean_binarize(pw, ph, &denoised, adaptive_radius);
    if let Some(decoded) = try_prepare_and_decode(pw, ph, &adaptive) {
        return Ok(decoded);
    }

    // Pass 4: Otsu binarization + symmetric threshold brackets around Otsu/midpoint
    let otsu_thr = otsu_threshold(&denoised);
    for thr in [
        otsu_thr,
        128u8,
        otsu_thr.saturating_add(16),
        otsu_thr.saturating_sub(16),
    ] {
        let binarized = binarize_with_threshold(&denoised, thr);
        if let Some(decoded) = try_prepare_and_decode(pw, ph, &binarized) {
            return Ok(decoded);
        }
    }

    // Pass 5: Sharpened denoised image (both grayscale and adaptive binary)
    let sharpened = sharpen_3x3(pw, ph, &denoised);
    if let Some(decoded) = try_prepare_and_decode(pw, ph, &sharpened) {
        return Ok(decoded);
    }
    let sharp_adaptive = adaptive_mean_binarize(pw, ph, &sharpened, adaptive_radius);
    if let Some(decoded) = try_prepare_and_decode(pw, ph, &sharp_adaptive) {
        return Ok(decoded);
    }

    // Pass 6: 3x3 Gaussian smoothing on denoised image (suppresses 2px speckle clusters)
    let smoothed = gaussian_3x3(pw, ph, &denoised);
    if let Some(decoded) = try_prepare_and_decode(pw, ph, &smoothed) {
        return Ok(decoded);
    }
    let smooth_adaptive = adaptive_mean_binarize(pw, ph, &smoothed, adaptive_radius);
    if let Some(decoded) = try_prepare_and_decode(pw, ph, &smooth_adaptive) {
        return Ok(decoded);
    }
    let smooth_otsu = otsu_threshold(&smoothed);
    for thr in [
        smooth_otsu,
        128u8,
        smooth_otsu.saturating_add(14),
        smooth_otsu.saturating_sub(14),
    ] {
        let bin = binarize_with_threshold(&smoothed, thr);
        if let Some(decoded) = try_prepare_and_decode(pw, ph, &bin) {
            return Ok(decoded);
        }
    }

    // Pass 7: 2x bilinear upsample + 5x5 median (rescues compact module_px <= 6 with clustered noise)
    if pw <= 800 && ph <= 800 {
        let (uw, uh, up) = upsample_2x_bilinear(pw, ph, &work_luma);
        let up_med5 = median_5x5_and_percentile_stretch(uw, uh, &up);
        if let Some(decoded) = try_prepare_and_decode(uw, uh, &up_med5) {
            return Ok(decoded);
        }
        let up_radius = (uw.min(uh) / 18).clamp(9, 45);
        let up_adaptive = adaptive_mean_binarize(uw, uh, &up_med5, up_radius);
        if let Some(decoded) = try_prepare_and_decode(uw, uh, &up_adaptive) {
            return Ok(decoded);
        }
        let up_otsu = otsu_threshold(&up_med5);
        for thr in [
            up_otsu,
            128u8,
            up_otsu.saturating_add(14),
            up_otsu.saturating_sub(14),
        ] {
            let bin = binarize_with_threshold(&up_med5, thr);
            if let Some(decoded) = try_prepare_and_decode(uw, uh, &bin) {
                return Ok(decoded);
            }
        }
    }

    // Pass 8: 2x box-downsampled denoised image (suppresses residual speckle clusters on dense QRs)
    if pw >= 64 && ph >= 64 {
        let (dw, dh, down) = box_downsample_2x(pw, ph, &denoised);
        if let Some(decoded) = try_prepare_and_decode(dw, dh, &down) {
            return Ok(decoded);
        }
        let down_thr = otsu_threshold(&down);
        for thr in [down_thr, 128u8] {
            let down_bin = binarize_with_threshold(&down, thr);
            if let Some(decoded) = try_prepare_and_decode(dw, dh, &down_bin) {
                return Ok(decoded);
            }
        }
    }

    Err(Error::MalformedPayload(
        "No decodable QR code found in image".into(),
    ))
}

fn try_prepare_and_decode(width: usize, height: usize, luma: &[u8]) -> Option<String> {
    let mut prepared =
        PreparedImage::prepare_from_greyscale(width, height, |x, y| luma[y * width + x]);
    let grids = prepared.detect_grids();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            return Some(content);
        }
    }
    None
}

fn median_3x3_and_percentile_stretch(width: usize, height: usize, luma: &[u8]) -> Vec<u8> {
    let total = width * height;
    let mut out = Vec::with_capacity(total);
    let mut hist = [0usize; 256];
    let mut window = [0u8; 9];

    for y in 0..height {
        for x in 0..width {
            let mut idx = 0usize;
            for dy in -1isize..=1 {
                let ny = (y as isize + dy).clamp(0, height as isize - 1) as usize;
                for dx in -1isize..=1 {
                    let nx = (x as isize + dx).clamp(0, width as isize - 1) as usize;
                    window[idx] = luma[ny * width + nx];
                    idx += 1;
                }
            }
            window.sort_unstable();
            let median = window[4];
            hist[usize::from(median)] += 1;
            out.push(median);
        }
    }

    let low_target = total / 50; // 2nd percentile
    let high_target = total.saturating_sub(total / 50).max(1); // 98th percentile
    let mut acc = 0usize;
    let mut low = 0u8;
    let mut high = 255u8;
    for (val, &count) in hist.iter().enumerate() {
        acc += count;
        if acc <= low_target {
            low = val as u8;
        }
        if acc >= high_target {
            high = val as u8;
            break;
        }
    }

    let range = u16::from(high.saturating_sub(low));
    if range > 0 && range < 255 {
        for px in &mut out {
            let clamped = (*px).clamp(low, high);
            let shifted = u16::from(clamped.saturating_sub(low));
            *px = ((shifted * 255) / range) as u8;
        }
    }

    out
}

fn sharpen_3x3(width: usize, height: usize, luma: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(width * height);
    for y in 0..height {
        for x in 0..width {
            let c = i32::from(luma[y * width + x]);
            let up = i32::from(luma[y.saturating_sub(1) * width + x]);
            let down = i32::from(luma[(y + 1).min(height - 1) * width + x]);
            let left = i32::from(luma[y * width + x.saturating_sub(1)]);
            let right = i32::from(luma[y * width + (x + 1).min(width - 1)]);
            let val = (5 * c - up - down - left - right).clamp(0, 255) as u8;
            out.push(val);
        }
    }
    out
}

fn adaptive_mean_binarize(width: usize, height: usize, luma: &[u8], radius: usize) -> Vec<u8> {
    let stride = width + 1;
    let mut integral = vec![0u64; (height + 1) * stride];
    for y in 0..height {
        let mut row_sum = 0u64;
        for x in 0..width {
            row_sum += u64::from(luma[y * width + x]);
            integral[(y + 1) * stride + (x + 1)] = integral[y * stride + (x + 1)] + row_sum;
        }
    }

    let mut out = Vec::with_capacity(width * height);
    for y in 0..height {
        let y0 = y.saturating_sub(radius);
        let y1 = (y + radius + 1).min(height);
        for x in 0..width {
            let x0 = x.saturating_sub(radius);
            let x1 = (x + radius + 1).min(width);
            let area = ((y1 - y0) * (x1 - x0)) as u64;
            let sum = (integral[y1 * stride + x1] + integral[y0 * stride + x0])
                .saturating_sub(integral[y0 * stride + x1] + integral[y1 * stride + x0]);
            let px = u64::from(luma[y * width + x]);
            // Slight bias keeps uniform quiet zones white while cleanly separating dark modules
            if px * area * 100 >= sum * 97 {
                out.push(255);
            } else {
                out.push(0);
            }
        }
    }
    out
}

fn otsu_threshold(luma: &[u8]) -> u8 {
    let mut hist = [0u64; 256];
    for &px in luma {
        hist[usize::from(px)] += 1;
    }
    let total = luma.len() as f64;
    let total_sum: f64 = hist
        .iter()
        .enumerate()
        .map(|(i, &c)| (i as f64) * (c as f64))
        .sum();

    let mut sum_bg = 0.0f64;
    let mut weight_bg = 0.0f64;
    let mut best_var = -1.0f64;
    let mut threshold = 127u8;

    for (t, &count) in hist.iter().enumerate() {
        weight_bg += count as f64;
        if weight_bg == 0.0 {
            continue;
        }
        let weight_fg = total - weight_bg;
        if weight_fg == 0.0 {
            break;
        }
        sum_bg += (t as f64) * (count as f64);
        let mean_bg = sum_bg / weight_bg;
        let mean_fg = (total_sum - sum_bg) / weight_fg;
        let diff = mean_bg - mean_fg;
        let var_between = weight_bg * weight_fg * diff * diff;
        if var_between > best_var {
            best_var = var_between;
            threshold = t as u8;
        }
    }

    threshold
}

fn box_downsample_2x(width: usize, height: usize, luma: &[u8]) -> (usize, usize, Vec<u8>) {
    let dw = width / 2;
    let dh = height / 2;
    let mut out = Vec::with_capacity(dw * dh);
    for y in 0..dh {
        let sy = y * 2;
        for x in 0..dw {
            let sx = x * 2;
            let sum = u16::from(luma[sy * width + sx])
                + u16::from(luma[sy * width + sx + 1])
                + u16::from(luma[(sy + 1) * width + sx])
                + u16::from(luma[(sy + 1) * width + sx + 1]);
            out.push((sum / 4) as u8);
        }
    }
    (dw, dh, out)
}

fn binarize_with_threshold(luma: &[u8], threshold: u8) -> Vec<u8> {
    luma.iter()
        .map(|&px| if px > threshold { 255 } else { 0 })
        .collect()
}

fn gaussian_3x3(width: usize, height: usize, luma: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(width * height);
    for y in 0..height {
        let ym = y.saturating_sub(1);
        let yp = (y + 1).min(height - 1);
        for x in 0..width {
            let xm = x.saturating_sub(1);
            let xp = (x + 1).min(width - 1);
            let sum = u16::from(luma[ym * width + xm])
                + 2 * u16::from(luma[ym * width + x])
                + u16::from(luma[ym * width + xp])
                + 2 * u16::from(luma[y * width + xm])
                + 4 * u16::from(luma[y * width + x])
                + 2 * u16::from(luma[y * width + xp])
                + u16::from(luma[yp * width + xm])
                + 2 * u16::from(luma[yp * width + x])
                + u16::from(luma[yp * width + xp]);
            out.push(((sum + 8) / 16) as u8);
        }
    }
    out
}

fn resize_bilinear(src_w: usize, src_h: usize, luma: &[u8], dst_w: usize, dst_h: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(dst_w * dst_h);
    let x_denom = dst_w.saturating_sub(1).max(1) as u64;
    let y_denom = dst_h.saturating_sub(1).max(1) as u64;
    for dy in 0..dst_h {
        let sy_fp = ((dy as u64) * (src_h.saturating_sub(1) as u64) * 256) / y_denom;
        let y0 = (sy_fp / 256) as usize;
        let fy = (sy_fp % 256) as u32;
        let y1 = (y0 + 1).min(src_h - 1);
        let inv_fy = 256 - fy;
        for dx in 0..dst_w {
            let sx_fp = ((dx as u64) * (src_w.saturating_sub(1) as u64) * 256) / x_denom;
            let x0 = (sx_fp / 256) as usize;
            let fx = (sx_fp % 256) as u32;
            let x1 = (x0 + 1).min(src_w - 1);
            let inv_fx = 256 - fx;

            let p00 = u32::from(luma[y0 * src_w + x0]);
            let p10 = u32::from(luma[y0 * src_w + x1]);
            let p01 = u32::from(luma[y1 * src_w + x0]);
            let p11 = u32::from(luma[y1 * src_w + x1]);

            let val = (p00 * inv_fx * inv_fy
                + p10 * fx * inv_fy
                + p01 * inv_fx * fy
                + p11 * fx * fy
                + 32_768)
                >> 16;
            out.push(val.min(255) as u8);
        }
    }
    out
}

fn downsample_max_edge(
    width: usize,
    height: usize,
    luma: &[u8],
    max_edge: usize,
) -> (usize, usize, Vec<u8>) {
    let (dw, dh) = if width >= height {
        (max_edge, (height * max_edge / width).max(1))
    } else {
        ((width * max_edge / height).max(1), max_edge)
    };
    (dw, dh, resize_bilinear(width, height, luma, dw, dh))
}

fn upsample_2x_bilinear(width: usize, height: usize, luma: &[u8]) -> (usize, usize, Vec<u8>) {
    let uw = width * 2;
    let uh = height * 2;
    (uw, uh, resize_bilinear(width, height, luma, uw, uh))
}

fn median_5x5_and_percentile_stretch(width: usize, height: usize, luma: &[u8]) -> Vec<u8> {
    let total = width * height;
    let mut out = Vec::with_capacity(total);
    let mut hist = [0usize; 256];
    let mut window = [0u8; 25];

    for y in 0..height {
        for x in 0..width {
            let mut idx = 0usize;
            for dy in -2isize..=2 {
                let ny = (y as isize + dy).clamp(0, height as isize - 1) as usize;
                for dx in -2isize..=2 {
                    let nx = (x as isize + dx).clamp(0, width as isize - 1) as usize;
                    window[idx] = luma[ny * width + nx];
                    idx += 1;
                }
            }
            window.sort_unstable();
            let median = window[12];
            hist[usize::from(median)] += 1;
            out.push(median);
        }
    }

    let low_target = total / 50;
    let high_target = total.saturating_sub(total / 50).max(1);
    let mut acc = 0usize;
    let mut low = 0u8;
    let mut high = 255u8;
    for (val, &count) in hist.iter().enumerate() {
        acc += count;
        if acc <= low_target {
            low = val as u8;
        }
        if acc >= high_target {
            high = val as u8;
            break;
        }
    }

    let range = u16::from(high.saturating_sub(low));
    if range > 0 && range < 255 {
        for px in &mut out {
            let clamped = (*px).clamp(low, high);
            let shifted = u16::from(clamped.saturating_sub(low));
            *px = ((shifted * 255) / range) as u8;
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::IdentityKeyPair;
    use crate::pairing::qr::QrPairingPayload;
    use image::codecs::jpeg::JpegEncoder;
    use image::codecs::png::PngEncoder;
    use image::{ColorType, GrayImage, ImageBuffer, ImageEncoder, Luma, LumaA, Rgba, RgbaImage};
    use qrcode::{Color, EcLevel, QrCode};

    fn render_qr_luma(payload: &str, ec: EcLevel, module_px: u32, quiet_modules: u32) -> GrayImage {
        let code = QrCode::with_error_correction_level(payload.as_bytes(), ec)
            .expect("invariant: QR encode succeeds");
        let qr_w = code.width() as u32;
        let total_modules = qr_w + quiet_modules * 2;
        let img_size = total_modules * module_px;
        let mut img = GrayImage::from_pixel(img_size, img_size, Luma([255u8]));
        let colors = code.to_colors();

        for my in 0..qr_w {
            for mx in 0..qr_w {
                let color = colors[(my * qr_w + mx) as usize];
                let val = match color {
                    Color::Dark => 0u8,
                    Color::Light => 255u8,
                };
                let start_x = (mx + quiet_modules) * module_px;
                let start_y = (my + quiet_modules) * module_px;
                for dy in 0..module_px {
                    for dx in 0..module_px {
                        img.put_pixel(start_x + dx, start_y + dy, Luma([val]));
                    }
                }
            }
        }
        img
    }

    fn encode_png(img: &GrayImage) -> Vec<u8> {
        let mut out = Vec::new();
        PngEncoder::new(&mut out)
            .write_image(
                img.as_raw(),
                img.width(),
                img.height(),
                ColorType::L8.into(),
            )
            .expect("encode png");
        out
    }

    fn encode_jpeg(img: &GrayImage, quality: u8) -> Vec<u8> {
        let mut out = Vec::new();
        JpegEncoder::new_with_quality(&mut out, quality)
            .write_image(
                img.as_raw(),
                img.width(),
                img.height(),
                ColorType::L8.into(),
            )
            .expect("encode jpeg");
        out
    }

    #[test]
    fn test_decode_clean_png_jpeg_and_rgba() {
        let identity = IdentityKeyPair::generate();
        let payload = QrPairingPayload::create(
            "dev_win_qr".into(),
            "Workstation".into(),
            "192.168.1.42".into(),
            42424,
            &identity,
            None,
        )
        .expect("create payload");
        let json = payload.to_json().expect("json");

        let gray = render_qr_luma(&json, EcLevel::M, 6, 4);

        // PNG decode
        let png_bytes = encode_png(&gray);
        assert_eq!(decode_qr_from_bytes(&png_bytes).expect("decode PNG"), json);

        // JPEG decode
        let jpg_bytes = encode_jpeg(&gray, 85);
        assert_eq!(decode_qr_from_bytes(&jpg_bytes).expect("decode JPEG"), json);

        // RGBA decode (semi-transparent dark modules over white background)
        let mut rgba = Vec::with_capacity((gray.width() * gray.height() * 4) as usize);
        for px in gray.as_raw() {
            if *px < 128 {
                rgba.extend_from_slice(&[0, 0, 0, 220]);
            } else {
                rgba.extend_from_slice(&[255, 255, 255, 255]);
            }
        }
        assert_eq!(
            decode_qr_from_rgba(gray.width(), gray.height(), &rgba).expect("decode RGBA"),
            json
        );
    }

    #[test]
    fn test_decode_transparent_background_rgba8_and_la8_png() {
        let identity = IdentityKeyPair::generate();
        let payload = QrPairingPayload::create(
            "dev_alpha_png".into(),
            "Transparent PNG".into(),
            "192.168.1.77".into(),
            42424,
            &identity,
            None,
        )
        .expect("create payload");
        let json = payload.to_json().expect("json");

        let code = QrCode::with_error_correction_level(json.as_bytes(), EcLevel::M)
            .expect("invariant: QR encode succeeds");
        let qr_w = code.width() as u32;
        let quiet_modules = 4u32;
        let module_px = 6u32;
        let img_size = (qr_w + quiet_modules * 2) * module_px;
        let colors = code.to_colors();

        let render_rgba_png = |fg: Rgba<u8>| -> Vec<u8> {
            let mut img = RgbaImage::from_pixel(img_size, img_size, Rgba([0, 0, 0, 0]));
            for my in 0..qr_w {
                for mx in 0..qr_w {
                    if colors[(my * qr_w + mx) as usize] == Color::Dark {
                        let start_x = (mx + quiet_modules) * module_px;
                        let start_y = (my + quiet_modules) * module_px;
                        for dy in 0..module_px {
                            for dx in 0..module_px {
                                img.put_pixel(start_x + dx, start_y + dy, fg);
                            }
                        }
                    }
                }
            }
            let mut out = Vec::new();
            PngEncoder::new(&mut out)
                .write_image(img.as_raw(), img_size, img_size, ColorType::Rgba8.into())
                .expect("encode rgba8 png");
            out
        };

        // 1. Rgba8 PNG with black foreground on transparent (0, 0, 0, 0) background
        let rgba_black_png = render_rgba_png(Rgba([0, 0, 0, 255]));
        assert_eq!(
            decode_qr_from_bytes(&rgba_black_png).expect("decode transparent Rgba8 black fg"),
            json
        );

        // 2. Rgba8 PNG with colored foreground on transparent (0, 0, 0, 0) background
        let rgba_colored_png = render_rgba_png(Rgba([16, 40, 200, 255]));
        assert_eq!(
            decode_qr_from_bytes(&rgba_colored_png).expect("decode transparent Rgba8 colored fg"),
            json
        );

        // 3. La8 PNG with LumaA([0, 0]) background + LumaA([0, 255]) foreground
        let mut la8_img: ImageBuffer<LumaA<u8>, Vec<u8>> =
            ImageBuffer::from_pixel(img_size, img_size, LumaA([0u8, 0u8]));
        for my in 0..qr_w {
            for mx in 0..qr_w {
                if colors[(my * qr_w + mx) as usize] == Color::Dark {
                    let start_x = (mx + quiet_modules) * module_px;
                    let start_y = (my + quiet_modules) * module_px;
                    for dy in 0..module_px {
                        for dx in 0..module_px {
                            la8_img.put_pixel(start_x + dx, start_y + dy, LumaA([0u8, 255u8]));
                        }
                    }
                }
            }
        }
        let mut la8_png = Vec::new();
        PngEncoder::new(&mut la8_png)
            .write_image(la8_img.as_raw(), img_size, img_size, ColorType::La8.into())
            .expect("encode la8 png");
        assert_eq!(
            decode_qr_from_bytes(&la8_png).expect("decode transparent La8 PNG"),
            json
        );
    }

    fn degrade_qr_blur_compress_speckle(base: &GrayImage) -> GrayImage {
        let w = base.width();
        let h = base.height();
        let mut noisy = base.clone();
        for y in 1..(h - 1) {
            for x in 1..(w - 1) {
                let mut sum = 0u32;
                for dy in -1i32..=1 {
                    for dx in -1i32..=1 {
                        let px = base
                            .get_pixel((x as i32 + dx) as u32, (y as i32 + dy) as u32)
                            .0[0];
                        sum += u32::from(px);
                    }
                }
                let mut val = (sum / 9) as u8;
                // Compress contrast into [40, 215]
                val = 40 + ((u16::from(val) * 175) / 255) as u8;
                // Deterministic salt-and-pepper speckles (~4% of pixels)
                if (x.wrapping_mul(73_856_093) ^ y.wrapping_mul(19_349_663)).is_multiple_of(25) {
                    val = if (x + y) % 2 == 0 { 255 } else { 0 };
                }
                noisy.put_pixel(x, y, Luma([val]));
            }
        }
        noisy
    }

    #[test]
    fn test_ut_pair_08_decode_noisy_blurred_and_occluded_qr() {
        let identity = IdentityKeyPair::from_bytes(&crate::crypto::hash_blake3(b"test-qr-noisy"));
        let payload = QrPairingPayload::build_signed(
            "dev_noisy".into(),
            "Noisy Device".into(),
            "10.0.0.15".into(),
            42424,
            1_700_000_000,
            &identity,
            None,
            None,
        )
        .expect("create payload");
        let json = payload.to_json().expect("json");

        // High error-correction QR (EcLevel::H tolerates up to 30% occlusion)
        let base = render_qr_luma(&json, EcLevel::H, 8, 4);
        let w = base.width();
        let h = base.height();

        // 1. Deterministic salt-and-pepper noise + contrast compression + slight box blur
        let noisy = degrade_qr_blur_compress_speckle(&base);
        let noisy_png = encode_png(&noisy);
        assert_eq!(
            decode_qr_from_bytes(&noisy_png).expect("decode noisy+blurred QR"),
            json
        );

        // 2. Occlude ~15% of the central QR data area (leaving the 3 finder patterns intact)
        let mut occluded = base;
        let cx_start = (w * 32) / 100;
        let cx_end = (w * 70) / 100;
        let cy_start = (h * 32) / 100;
        let cy_end = (h * 70) / 100; // 0.38 * 0.38 = ~14.4% total image area
        for y in cy_start..cy_end {
            for x in cx_start..cx_end {
                occluded.put_pixel(x, y, Luma([255]));
            }
        }
        let occluded_png = encode_png(&occluded);
        assert_eq!(
            decode_qr_from_bytes(&occluded_png).expect("decode ~15% occluded QR"),
            json
        );
    }

    #[test]
    fn test_ut_pair_08_multi_seed_blurred_speckled_qr_robustness() {
        for seed in 0x10u8..0x1Cu8 {
            let identity = IdentityKeyPair::from_bytes(&crate::crypto::hash_blake3(&[b'm', seed]));
            let payload = QrPairingPayload::build_signed(
                format!("dev_seed_{seed}"),
                "Multi-Seed Node".into(),
                "192.168.10.22".into(),
                42424,
                1_700_000_000 + u64::from(seed),
                &identity,
                None,
                None,
            )
            .expect("create payload");
            let json = payload.to_json().expect("json");
            let base = render_qr_luma(&json, EcLevel::H, 8, 4);
            let noisy = degrade_qr_blur_compress_speckle(&base);
            let noisy_png = encode_png(&noisy);
            let decoded = decode_qr_from_bytes(&noisy_png)
                .unwrap_or_else(|e| panic!("seed {seed} failed to decode noisy+blurred QR: {e}"));
            assert_eq!(decoded, json);
        }
    }

    #[test]
    fn test_decode_center_gray_occlusion_and_speckles() {
        let identity =
            IdentityKeyPair::from_bytes(&crate::crypto::hash_blake3(b"test-qr-center-occ"));
        let payload = QrPairingPayload::build_signed(
            "dev_occ".into(),
            "Occluded Node".into(),
            "10.0.0.42".into(),
            42424,
            1_700_000_000,
            &identity,
            None,
            None,
        )
        .expect("create payload");
        let json = payload.to_json().expect("json");
        let mut base = render_qr_luma(&json, EcLevel::H, 8, 4);
        let (w, h) = (base.width(), base.height());
        let side = (((w * h) as f32) * 0.125).sqrt() as u32;
        let x0 = w.saturating_sub(side) / 2;
        let y0 = h.saturating_sub(side) / 2;
        for y in y0..(y0 + side).min(h) {
            for x in x0..(x0 + side).min(w) {
                base.put_pixel(x, y, Luma([220]));
            }
        }
        let mut rng = 0x55AAu64;
        for y in 0..h {
            for x in 0..w {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                if rng.is_multiple_of(120) {
                    let p = base.get_pixel(x, y).0[0];
                    let delta = if p > 128 {
                        p.saturating_sub(35)
                    } else {
                        p.saturating_add(35)
                    };
                    base.put_pixel(x, y, Luma([delta]));
                }
            }
        }
        let png = encode_png(&base);
        let res = decode_qr_from_bytes(&png);
        assert_eq!(res.expect("repro tier2_f5_02"), json);
    }

    #[test]
    fn test_ut_pair_08_prng_4pct_speckle_blur_compress_module_px6_20_seeds() {
        for seed in 0u64..20u64 {
            let key_bytes = crate::crypto::hash_blake3(&seed.to_le_bytes());
            let identity = IdentityKeyPair::from_bytes(&key_bytes);
            let payload = QrPairingPayload::build_signed(
                format!("dev_px6_{seed}"),
                "Compact PRNG Node".into(),
                "192.168.1.55".into(),
                42424,
                1_700_000_000 + seed,
                &identity,
                None,
                None,
            )
            .expect("create payload");
            let json = payload.to_json().expect("json");
            let base = render_qr_luma(&json, EcLevel::H, 6, 4);
            let w = base.width();
            let h = base.height();
            let mut noisy = base.clone();

            let mut rng = 0x9E37_79B9_7F4A_7C15u64 ^ seed.wrapping_mul(0xBF58_476D_1CE4_E5B9);
            for y in 1..(h - 1) {
                for x in 1..(w - 1) {
                    let mut sum = 0u32;
                    for dy in -1i32..=1 {
                        for dx in -1i32..=1 {
                            let px = base
                                .get_pixel((x as i32 + dx) as u32, (y as i32 + dy) as u32)
                                .0[0];
                            sum += u32::from(px);
                        }
                    }
                    let mut val = (sum / 9) as u8;
                    val = 40 + ((u16::from(val) * 175) / 255) as u8;
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    if rng.is_multiple_of(25) {
                        val = if (rng & 1) == 0 { 255 } else { 0 };
                    }
                    noisy.put_pixel(x, y, Luma([val]));
                }
            }

            let png = encode_png(&noisy);
            let decoded = decode_qr_from_bytes(&png).unwrap_or_else(|e| {
                panic!("seed {seed} (module_px=6, PRNG 4% speckle + blur + compress) failed: {e}")
            });
            assert_eq!(decoded, json);

            // Also verify compact payload (smaller QR version) with minimal metadata
            let min_payload = QrPairingPayload::build_signed(
                format!("d{seed}"),
                "N".into(),
                "10.0.0.1".into(),
                42424,
                1_700_000_000 + seed,
                &identity,
                None,
                None,
            )
            .expect("create minimal payload");
            let min_json = min_payload.to_json().expect("json");
            let min_base = render_qr_luma(&min_json, EcLevel::H, 6, 4);
            let mw = min_base.width();
            let mh = min_base.height();
            let mut min_noisy = min_base.clone();
            let mut rng2 = 0xD1B5_4A32_D192_ED03u64 ^ seed.wrapping_mul(0x94D0_49BB_1331_11EB);
            for y in 1..(mh - 1) {
                for x in 1..(mw - 1) {
                    let mut sum = 0u32;
                    for dy in -1i32..=1 {
                        for dx in -1i32..=1 {
                            let px = min_base
                                .get_pixel((x as i32 + dx) as u32, (y as i32 + dy) as u32)
                                .0[0];
                            sum += u32::from(px);
                        }
                    }
                    let mut val = (sum / 9) as u8;
                    val = 40 + ((u16::from(val) * 175) / 255) as u8;
                    rng2 ^= rng2 << 13;
                    rng2 ^= rng2 >> 7;
                    rng2 ^= rng2 << 17;
                    if rng2.is_multiple_of(25) {
                        val = if (rng2 & 2) == 0 { 255 } else { 0 };
                    }
                    min_noisy.put_pixel(x, y, Luma([val]));
                }
            }
            let min_png = encode_png(&min_noisy);
            let min_decoded = decode_qr_from_bytes(&min_png).unwrap_or_else(|e| {
                panic!("seed {seed} (minimal module_px=6, PRNG 4% speckle) failed: {e}")
            });
            assert_eq!(min_decoded, min_json);
        }
    }

    #[test]
    fn test_decode_oversized_2000px_degraded_qr_downsamples_cleanly() {
        let identity =
            IdentityKeyPair::from_bytes(&crate::crypto::hash_blake3(b"test-qr-oversized"));
        let payload = QrPairingPayload::build_signed(
            "dev_large".into(),
            "Large Image".into(),
            "192.168.1.99".into(),
            42424,
            1_700_000_000,
            &identity,
            None,
            None,
        )
        .expect("create payload");
        let json = payload.to_json().expect("json");
        let base = render_qr_luma(&json, EcLevel::H, 24, 4);
        let degraded = degrade_qr_blur_compress_speckle(&base);
        assert!(degraded.width().max(degraded.height()) > MAX_MULTI_PASS_EDGE_PX as u32);
        let png = encode_png(&degraded);
        assert_eq!(
            decode_qr_from_bytes(&png).expect("decode oversized degraded QR"),
            json
        );
    }

    #[test]
    fn test_decode_rejects_invalid_inputs() {
        assert!(matches!(
            decode_qr_from_bytes(&[]),
            Err(Error::MalformedPayload(_))
        ));
        assert!(matches!(
            decode_qr_from_bytes(b"not a valid image"),
            Err(Error::MalformedPayload(_))
        ));
        assert!(matches!(
            decode_qr_from_rgba(0, 10, &[]),
            Err(Error::MalformedPayload(_))
        ));
        assert!(matches!(
            decode_qr_from_rgba(10, 10, &[0u8; 12]),
            Err(Error::MalformedPayload(_))
        ));
        // Overflow-safe check
        assert!(matches!(
            decode_qr_from_rgba(u32::MAX, u32::MAX, &[0u8; 4]),
            Err(Error::MalformedPayload(_))
        ));
        // Blank white PNG -> no QR code found
        let blank = GrayImage::from_pixel(64, 64, Luma([255u8]));
        let blank_png = encode_png(&blank);
        assert!(matches!(
            decode_qr_from_bytes(&blank_png),
            Err(Error::MalformedPayload(_))
        ));
    }
}
