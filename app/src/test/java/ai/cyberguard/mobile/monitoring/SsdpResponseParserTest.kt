package ai.cyberguard.mobile.monitoring

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SsdpResponseParserTest {
    private val response = """
        HTTP/1.1 200 OK
        CACHE-CONTROL: max-age=1800
        LOCATION: http://192.168.1.1:80/description.xml
        SERVER: Linux/4.4 UPnP/1.0 ExampleRouter/1.0
        ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1
        USN: uuid:1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1
    """.trimIndent().replace("\n", "\r\n")

    @Test fun validResponseParsesHeaders() {
        val ad = SsdpResponseParser.parse(response, "192.168.1.1", 42L)!!
        assertEquals("192.168.1.1", ad.host)
        assertEquals("urn:schemas-upnp-org:device:InternetGatewayDevice:1", ad.st)
        assertEquals("Linux/4.4 UPnP/1.0 ExampleRouter/1.0", ad.server)
        assertEquals("http://192.168.1.1:80/description.xml", ad.location)
        assertEquals(42L, ad.observedAt)
    }

    @Test fun headersAreCaseInsensitiveAndStIsRequired() {
        val oddCase = "HTTP/1.1 200 OK\r\nst: upnp:rootdevice\r\n"
        assertEquals("upnp:rootdevice", SsdpResponseParser.parse(oddCase, "10.0.0.2", 1L)!!.st)
        assertNull(SsdpResponseParser.parse("HTTP/1.1 200 OK\r\nSERVER: x\r\n", "10.0.0.2", 1L))
    }

    @Test fun nonOkAndMalformedPayloadsAreRejected() {
        assertNull(SsdpResponseParser.parse("NOTIFY * HTTP/1.1\r\nST: x\r\n", "10.0.0.2", 1L))
        assertNull(SsdpResponseParser.parse("garbage", "10.0.0.2", 1L))
        assertNull(SsdpResponseParser.parse("", "10.0.0.2", 1L))
    }

    @Test fun dedupeKeepsOnePerHostStUsn() {
        val ad = SsdpResponseParser.parse(response, "192.168.1.1", 1L)!!
        assertEquals(1, SsdpResponseParser.dedupe(listOf(ad, ad.copy(observedAt = 2L))).size)
        assertEquals(2, SsdpResponseParser.dedupe(listOf(ad, ad.copy(st = "upnp:rootdevice"))).size)
    }
}
