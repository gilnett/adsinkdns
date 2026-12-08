package com.adsinkdns.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class NotificationMetricLayoutTest {

    private fun resolveLayoutFile(): File {
        val candidates = listOf(
            File("src/main/res/layout/notification_metric_vpn.xml"),
            File("app/src/main/res/layout/notification_metric_vpn.xml"),
        )
        return candidates.firstOrNull { it.exists() }
            ?: error("Could not locate notification_metric_vpn.xml from ${File(".").absolutePath}")
    }

    @Test
    fun notification_metric_vpn_xml_has_three_columns_blocked_queries_shield() {
        val file = resolveLayoutFile()
        val doc = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = true
        }.newDocumentBuilder().parse(file)

        val linearLayouts = doc.getElementsByTagName("LinearLayout")
        var foundWeightSum3 = false
        for (i in 0 until linearLayouts.length) {
            val weightSum = linearLayouts.item(i).attributes?.getNamedItem("android:weightSum")?.nodeValue
            if (weightSum == "3") {
                foundWeightSum3 = true
                break
            }
        }
        assertTrue("Expected horizontal LinearLayout with android:weightSum=\"3\"", foundWeightSum3)

        val textViews = doc.getElementsByTagName("TextView")
        val idToText = mutableMapOf<String, String>()
        for (i in 0 until textViews.length) {
            val attrs = textViews.item(i).attributes ?: continue
            val id = attrs.getNamedItem("android:id")?.nodeValue ?: continue
            val text = attrs.getNamedItem("android:text")?.nodeValue ?: ""
            idToText[id] = text
        }

        assertEquals("Blocked", idToText["@+id/metric_blocked_label"])
        assertNotNull(idToText["@+id/metric_blocked_value"])
        assertEquals("Queries", idToText["@+id/metric_queries_label"])
        assertNotNull(idToText["@+id/metric_queries_value"])
        assertEquals("Shield", idToText["@+id/metric_status_label"])
        assertNotNull(idToText["@+id/metric_status_value"])

        for ((id, text) in idToText) {
            assertTrue("Expected 7-bit ASCII text for $id: $text", text.all { it.code < 128 })
        }
    }
}
