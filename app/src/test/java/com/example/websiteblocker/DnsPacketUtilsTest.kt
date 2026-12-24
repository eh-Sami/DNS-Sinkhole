package com.example.websiteblocker

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetAddress

class DnsPacketUtilsTest {

    private fun buildDnsQuery(
        txId: Int,
        domain: String,
        qtype: Int = 1,
        qclass: Int = 1,
        rd: Boolean = true
    ): ByteArray {
        val out = ByteArrayOutputStream()
        // Header (12 bytes)
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(if (rd) 0x01 else 0x00) // RD
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT = 0
        out.write(0x00); out.write(0x00) // NSCOUNT = 0
        out.write(0x00); out.write(0x00) // ARCOUNT = 0

        for (label in domain.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0x00)
        out.write((qtype ushr 8) and 0xFF); out.write(qtype and 0xFF)
        out.write((qclass ushr 8) and 0xFF); out.write(qclass and 0xFF)
        return out.toByteArray()
    }

    private fun buildDnsResponseWithTtls(domain: String, ttls: List<Long>): ByteArray {
        val out = ByteArrayOutputStream()
        // Header
        out.write(0x12); out.write(0x34) // TX ID
        out.write(0x81); out.write(0x80) // QR=1, RD=1, RA=1
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write((ttls.size ushr 8) and 0xFF); out.write(ttls.size and 0xFF)
        out.write(0x00); out.write(0x00) // NSCOUNT
        out.write(0x00); out.write(0x00) // ARCOUNT

        for (label in domain.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0x00)
        out.write(0x00); out.write(0x01) // A
        out.write(0x00); out.write(0x01) // IN

        for (ttl in ttls) {
            out.write(0xC0); out.write(0x0C) // compression pointer to offset 12
            out.write(0x00); out.write(0x01) // A
            out.write(0x00); out.write(0x01) // IN
            out.write(((ttl ushr 24) and 0xFF).toInt())
            out.write(((ttl ushr 16) and 0xFF).toInt())
            out.write(((ttl ushr 8) and 0xFF).toInt())
            out.write((ttl and 0xFF).toInt())
            out.write(0x00); out.write(0x04) // RDLENGTH = 4
            out.write(93); out.write(184); out.write(216); out.write(34)
        }
        return out.toByteArray()
    }

    @Test
    fun parseDnsQuestion_validQueryAndLowercases() {
        val query = buildDnsQuery(txId = 0xABCD, domain = "Sub.Example.COM", qtype = 28, rd = true)
        val parsed = DnsPacketUtils.parseDnsQuestion(query)
        assertNotNull(parsed)
        assertEquals(0xABCD, parsed!!.transactionId)
        assertEquals("sub.example.com", parsed.domain)
        assertEquals(28, parsed.qtype)
        assertEquals(1, parsed.qclass)
        assertTrue(parsed.rdFlag)
        assertEquals(query.size, parsed.questionEndOffset)
    }

    @Test
    fun parseDnsQuestion_rejectsResponsesAndMalformed() {
        // Empty and truncated
        assertNull(DnsPacketUtils.parseDnsQuestion(ByteArray(0)))
        assertNull(DnsPacketUtils.parseDnsQuestion(ByteArray(12)))

        // Response packet (QR=1)
        val response = buildDnsResponseWithTtls("example.com", listOf(300L))
        assertNull(DnsPacketUtils.parseDnsQuestion(response))

        // Compression pointer in question
        val bad = buildDnsQuery(1, "a.b").copyOf()
        bad[12] = 0xC0.toByte()
        bad[13] = 0x0C.toByte()
        assertNull(DnsPacketUtils.parseDnsQuestion(bad))

        // Truncated inside label
        val truncated = buildDnsQuery(1, "example.com").copyOfRange(0, 18)
        assertNull(DnsPacketUtils.parseDnsQuestion(truncated))
    }

    @Test
    fun buildNxDomainResponse_setsExpectedFlagsAndCounts() {
        val query = buildDnsQuery(txId = 0x4242, domain = "facebook.com", qtype = 1, rd = true)
        val question = DnsPacketUtils.parseDnsQuestion(query)!!
        val nx = DnsPacketUtils.buildNxDomainResponse(query, question)

        assertEquals(0x4242, DnsPacketUtils.readUInt16(nx, 0))
        val flags = DnsPacketUtils.readUInt16(nx, 2)
        assertTrue((flags and 0x8000) != 0) // QR = 1
        assertTrue((flags and 0x0400) != 0) // AA = 1
        assertTrue((flags and 0x0100) != 0) // RD = 1
        assertTrue((flags and 0x0080) != 0) // RA = 1
        assertEquals(3, flags and 0x000F)   // RCODE = NXDOMAIN
        assertEquals(1, DnsPacketUtils.readUInt16(nx, 4)) // QDCOUNT = 1
        assertEquals(0, DnsPacketUtils.readUInt16(nx, 6)) // ANCOUNT = 0
        assertEquals(0, DnsPacketUtils.readUInt16(nx, 8)) // NSCOUNT = 0
        assertEquals(0, DnsPacketUtils.readUInt16(nx, 10)) // ARCOUNT = 0

        // Question without RD flag stays cleared
        val queryNoRd = buildDnsQuery(txId = 0x1111, domain = "ads.test", rd = false)
        val qNoRd = DnsPacketUtils.parseDnsQuestion(queryNoRd)!!
        val nxNoRd = DnsPacketUtils.buildNxDomainResponse(queryNoRd, qNoRd)
        assertFalse((DnsPacketUtils.readUInt16(nxNoRd, 2) and 0x0100) != 0)
    }

    @Test
    fun extractMinTtlSeconds_usesMinAndClamps() {
        val multi = buildDnsResponseWithTtls("example.com", listOf(600L, 180L, 3600L))
        assertEquals(180L, DnsPacketUtils.extractMinTtlSeconds(multi))

        val tiny = buildDnsResponseWithTtls("example.com", listOf(5L))
        assertEquals(60L, DnsPacketUtils.extractMinTtlSeconds(tiny))

        val huge = buildDnsResponseWithTtls("example.com", listOf(86_400L))
        assertEquals(3600L, DnsPacketUtils.extractMinTtlSeconds(huge))

        // No answers falls back
        val noAnswer = buildDnsResponseWithTtls("example.com", emptyList())
        assertEquals(300L, DnsPacketUtils.extractMinTtlSeconds(noAnswer))

        // Corrupted falls back
        assertEquals(300L, DnsPacketUtils.extractMinTtlSeconds(ByteArray(4)))
    }

    @Test
    fun buildIpv4UdpPacket_checksumVerifiesToZero() {
        val src = byteArrayOf(10, 0, 0, 2)
        val dst = byteArrayOf(10, 0, 0, 1)
        val payload = byteArrayOf(1, 2, 3, 4, 5) // odd length
        val packet = DnsPacketUtils.buildIpv4UdpPacket(src, dst, 53, 45678, payload)

        assertEquals(20 + 8 + payload.size, packet.size)
        assertEquals(0x45, packet[0].toInt() and 0xFF)
        assertEquals(17, packet[9].toInt() and 0xFF)
        assertEquals(53, DnsPacketUtils.readUInt16(packet, 20))
        assertEquals(45678, DnsPacketUtils.readUInt16(packet, 22))
        // Summing IPv4 header including its checksum must equal 0
        assertEquals(0, DnsPacketUtils.calculateInternetChecksum(packet, 0, 20).toInt())
    }

    @Test
    fun buildIpv6UdpPacket_checksumVerifiesToZero() {
        val src = InetAddress.getByName("fc00::2").address
        val dst = InetAddress.getByName("fc00::1").address
        val payload = byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte(), 0x42)
        val packet = DnsPacketUtils.buildIpv6UdpPacket(src, dst, 53, 51234, payload)

        assertEquals(40 + 8 + payload.size, packet.size)
        assertEquals(6, (packet[0].toInt() and 0xFF) ushr 4)
        assertEquals(17, packet[6].toInt() and 0xFF)
        val checksum = DnsPacketUtils.readUInt16(packet, 46)
        assertTrue(checksum != 0)
        // Recomputing pseudo-header + UDP header (with embedded checksum) must yield 0
        val verify = DnsPacketUtils.calculateIpv6UdpChecksum(src, dst, packet, 40, 8 + payload.size)
        assertEquals(0, verify.toInt())
    }

    @Test
    fun normalizeDomain_handlesUrlsAndRejectsInvalid() {
        assertEquals("example.com", DnsPacketUtils.normalizeDomain("example.com"))
        assertEquals("example.com", DnsPacketUtils.normalizeDomain("  EXAMPLE.COM.  "))
        assertEquals("ads.example.com", DnsPacketUtils.normalizeDomain("https://ads.example.com:8443/path?x=1#top"))
        assertEquals("sub.example.com", DnsPacketUtils.normalizeDomain("*.sub.example.com"))
        assertEquals("example.com", DnsPacketUtils.normalizeDomain("user@example.com/login"))

        assertNull(DnsPacketUtils.normalizeDomain(""))
        assertNull(DnsPacketUtils.normalizeDomain("   "))
        assertNull(DnsPacketUtils.normalizeDomain("localhost"))
        assertNull(DnsPacketUtils.normalizeDomain("not a domain.com"))
        assertNull(DnsPacketUtils.normalizeDomain("example..com"))
        assertNull(DnsPacketUtils.normalizeDomain("-bad.com"))
        assertNull(DnsPacketUtils.normalizeDomain("123.456"))
    }

    private fun buildDnsResponseWithFlags(flagsByte0: Int, flagsByte1: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0x12); out.write(0x34) // TX ID
        out.write(flagsByte0)
        out.write(flagsByte1)
        out.write(0x00); out.write(0x00) // QDCOUNT
        out.write(0x00); out.write(0x00) // ANCOUNT
        out.write(0x00); out.write(0x00) // NSCOUNT
        out.write(0x00); out.write(0x00) // ARCOUNT
        return out.toByteArray()
    }

    @Test
    fun isCacheableDnsResponse_acceptsOnlyCompleteNoErrorAndNxDomain() {
        // NOERROR (QR=1, TC=0, RCODE=0)
        assertTrue(DnsPacketUtils.isCacheableDnsResponse(buildDnsResponseWithFlags(0x81, 0x80)))
        // NXDOMAIN (QR=1, TC=0, RCODE=3)
        assertTrue(DnsPacketUtils.isCacheableDnsResponse(buildDnsResponseWithFlags(0x81, 0x83)))

        // Query (QR=0)
        assertFalse(DnsPacketUtils.isCacheableDnsResponse(buildDnsResponseWithFlags(0x01, 0x00)))
        // Truncated (QR=1, TC=1, RCODE=0)
        assertFalse(DnsPacketUtils.isCacheableDnsResponse(buildDnsResponseWithFlags(0x83, 0x80)))
        // FORMERR (RCODE=1)
        assertFalse(DnsPacketUtils.isCacheableDnsResponse(buildDnsResponseWithFlags(0x81, 0x81)))
        // SERVFAIL (RCODE=2)
        assertFalse(DnsPacketUtils.isCacheableDnsResponse(buildDnsResponseWithFlags(0x81, 0x82)))
        // NOTIMP (RCODE=4)
        assertFalse(DnsPacketUtils.isCacheableDnsResponse(buildDnsResponseWithFlags(0x81, 0x84)))
        // REFUSED (RCODE=5)
        assertFalse(DnsPacketUtils.isCacheableDnsResponse(buildDnsResponseWithFlags(0x81, 0x85)))
        // Truncated header
        assertFalse(DnsPacketUtils.isCacheableDnsResponse(ByteArray(11)))
    }

    @Test
    fun extractMinTtlSeconds_usesSoaMinimumForNegativeResponse() {
        val out = ByteArrayOutputStream()
        // Header: NXDOMAIN with 1 question, 0 answers, 1 authority (SOA)
        out.write(0x12); out.write(0x34)
        out.write(0x81); out.write(0x83)
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT = 0
        out.write(0x00); out.write(0x01) // NSCOUNT = 1
        out.write(0x00); out.write(0x00) // ARCOUNT = 0

        // Question: example.com A IN
        out.write(7); out.write("example".toByteArray(Charsets.US_ASCII))
        out.write(3); out.write("com".toByteArray(Charsets.US_ASCII))
        out.write(0x00)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x01)

        // Authority: SOA record with record TTL=1800 and SOA MINIMUM=240
        out.write(0xC0); out.write(0x0C) // name pointer
        out.write(0x00); out.write(0x06) // RTYPE = SOA
        out.write(0x00); out.write(0x01) // RCLASS = IN
        out.write(0x00); out.write(0x00); out.write(0x07); out.write(0x08) // TTL = 1800
        val rdata = ByteArray(24) // minimal dummy SOA RDATA >= 20 bytes
        // Last 4 bytes = SOA MINIMUM = 240 (0x000000F0)
        rdata[23] = 240.toByte()
        out.write(0x00); out.write(rdata.size)
        out.write(rdata)

        assertEquals(240L, DnsPacketUtils.extractMinTtlSeconds(out.toByteArray()))
    }
}
