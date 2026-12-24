package com.example.websiteblocker

import java.nio.ByteBuffer
import java.util.Locale

/**
 * Lightweight, allocation-conscious DNS & IP/UDP packet utilities.
 *
 * Avoids heavy per-query object parsing in the VPN hot path and supports both
 * IPv4 and IPv6 DNS packets (including mandatory IPv6 UDP checksums).
 */
object DnsPacketUtils {

    private const val DNS_HEADER_LENGTH = 12
    private const val IP_PROTOCOL_UDP = 17
    private const val IPV4_HEADER_LENGTH = 20
    private const val IPV6_HEADER_LENGTH = 40
    private const val UDP_HEADER_LENGTH = 8

    private val DOMAIN_LABEL_REGEX = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

    data class DnsQuestion(
        val transactionId: Int,
        val domain: String,
        val qtype: Int,
        val qclass: Int,
        val questionEndOffset: Int,
        val rdFlag: Boolean
    )

    /**
     * Parses a raw DNS query wire payload (UDP payload).
     * Returns null if the packet is malformed, truncated, not a query, or has no question.
     */
    fun parseDnsQuestion(payload: ByteArray, length: Int = payload.size): DnsQuestion? {
        if (length < DNS_HEADER_LENGTH + 5) return null

        val flags = readUInt16(payload, 2)
        // QR bit (0x8000) must be 0 for a query
        if ((flags and 0x8000) != 0) return null

        val qdCount = readUInt16(payload, 4)
        if (qdCount < 1) return null

        val txId = readUInt16(payload, 0)
        val rdFlag = (flags and 0x0100) != 0

        var offset = DNS_HEADER_LENGTH
        val nameBuilder = StringBuilder(64)

        while (true) {
            if (offset >= length) return null
            val labelLen = payload[offset].toInt() and 0xFF
            if (labelLen == 0) {
                offset++
                break
            }
            // Reject compression pointers (top 2 bits set) in query questions
            if ((labelLen and 0xC0) != 0) return null
            offset++
            if (offset + labelLen > length) return null

            if (nameBuilder.isNotEmpty()) {
                nameBuilder.append('.')
            }
            for (i in 0 until labelLen) {
                val c = payload[offset + i].toInt() and 0xFF
                // ASCII lowercase inline without extra String allocations
                val lower = if (c in 'A'.code..'Z'.code) (c + 32).toChar() else c.toChar()
                nameBuilder.append(lower)
            }
            offset += labelLen
        }

        // Need 4 bytes for QTYPE and QCLASS
        if (offset + 4 > length) return null

        val qtype = readUInt16(payload, offset)
        val qclass = readUInt16(payload, offset + 2)
        val questionEndOffset = offset + 4

        val domain = nameBuilder.toString()
        if (domain.isEmpty()) return null

        return DnsQuestion(
            transactionId = txId,
            domain = domain,
            qtype = qtype,
            qclass = qclass,
            questionEndOffset = questionEndOffset,
            rdFlag = rdFlag
        )
    }

    /**
     * Constructs a minimal RFC-compliant NXDOMAIN DNS response directly from the query wire bytes.
     */
    fun buildNxDomainResponse(queryPayload: ByteArray, question: DnsQuestion): ByteArray {
        val responseLength = question.questionEndOffset
        val response = ByteArray(responseLength)
        // Copy header + question section verbatim
        System.arraycopy(queryPayload, 0, response, 0, responseLength)

        // Flags: QR=1, Opcode=0, AA=1, TC=0, RD=(copied), RA=1, Z=0, RCODE=3 (NXDOMAIN)
        val flagsByte0 = 0x84 or (if (question.rdFlag) 0x01 else 0x00)
        val flagsByte1 = 0x83 // RA=1, RCODE=3
        response[2] = flagsByte0.toByte()
        response[3] = flagsByte1.toByte()

        // QDCOUNT = 1
        response[4] = 0
        response[5] = 1
        // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        for (i in 6 until 12) {
            response[i] = 0
        }

        return response
    }

    /**
     * Returns true only if the DNS response is safe to cache:
     * must be a complete (TC=0) response (QR=1) with RCODE NOERROR (0) or NXDOMAIN (3).
     * Prevents caching transient upstream errors (SERVFAIL, REFUSED, FORMERR, etc.) or truncated packets.
     */
    fun isCacheableDnsResponse(payload: ByteArray, length: Int = payload.size): Boolean {
        if (length < DNS_HEADER_LENGTH) return false
        val flags = readUInt16(payload, 2)
        val isResponse = (flags and 0x8000) != 0
        if (!isResponse) return false
        val isTruncated = (flags and 0x0200) != 0
        if (isTruncated) return false
        val rcode = flags and 0x000F
        return rcode == 0 || rcode == 3
    }

    /**
     * Extracts the minimum TTL (in seconds) across Answer records (or Authority/SOA for negative responses).
     * Clamped to [minSeconds, maxSeconds]. Falls back to [fallbackSeconds] if no suitable record exists
     * or if the packet cannot be safely parsed.
     */
    fun extractMinTtlSeconds(
        payload: ByteArray,
        length: Int = payload.size,
        fallbackSeconds: Long = 300L,
        minSeconds: Long = 60L,
        maxSeconds: Long = 3600L
    ): Long {
        if (length < DNS_HEADER_LENGTH) return fallbackSeconds

        val qdCount = readUInt16(payload, 4)
        val anCount = readUInt16(payload, 6)
        val nsCount = readUInt16(payload, 8)

        var offset = DNS_HEADER_LENGTH

        // Skip questions
        for (i in 0 until qdCount) {
            offset = skipDnsName(payload, offset, length) ?: return fallbackSeconds
            if (offset + 4 > length) return fallbackSeconds
            offset += 4 // QTYPE + QCLASS
        }

        var minTtl = Long.MAX_VALUE

        // Inspect Answer records first
        for (i in 0 until anCount) {
            offset = skipDnsName(payload, offset, length) ?: break
            if (offset + 10 > length) break
            val ttl = readUInt32(payload, offset + 4)
            val rdLength = readUInt16(payload, offset + 8)
            offset += 10
            if (offset + rdLength > length) break
            if (ttl in 0 until minTtl) {
                minTtl = ttl
            }
            offset += rdLength
        }

        // If no answer records (e.g. NXDOMAIN / NODATA), check Authority section (SOA TTL)
        if (minTtl == Long.MAX_VALUE && nsCount > 0) {
            for (i in 0 until nsCount) {
                offset = skipDnsName(payload, offset, length) ?: break
                if (offset + 10 > length) break
                val rtype = readUInt16(payload, offset)
                val ttl = readUInt32(payload, offset + 4)
                val rdLength = readUInt16(payload, offset + 8)
                offset += 10
                if (offset + rdLength > length) break
                if (rtype == 6) { // SOA record
                    var effectiveTtl = ttl
                    // SOA MINIMUM is the last 4 bytes of RDATA
                    if (rdLength >= 20) {
                        val soaMin = readUInt32(payload, offset + rdLength - 4)
                        effectiveTtl = minOf(ttl, soaMin)
                    }
                    if (effectiveTtl in 0 until minTtl) {
                        minTtl = effectiveTtl
                    }
                }
                offset += rdLength
            }
        }

        if (minTtl == Long.MAX_VALUE) return fallbackSeconds
        return minTtl.coerceIn(minSeconds, maxSeconds)
    }

    /**
     * Skips a DNS name (handling compression pointers safely). Returns new offset after the name, or null on error.
     */
    private fun skipDnsName(payload: ByteArray, startOffset: Int, length: Int): Int? {
        var offset = startOffset
        var steps = 0
        while (offset < length && steps < 128) {
            val len = payload[offset].toInt() and 0xFF
            if (len == 0) {
                return offset + 1
            }
            if ((len and 0xC0) == 0xC0) {
                // Compression pointer consumes 2 bytes and terminates the name here
                if (offset + 2 > length) return null
                return offset + 2
            }
            if ((len and 0xC0) != 0) {
                // Invalid label type
                return null
            }
            offset += 1 + len
            steps++
        }
        return null
    }

    /**
     * Builds an IPv4/UDP response packet.
     */
    fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val totalLength = IPV4_HEADER_LENGTH + UDP_HEADER_LENGTH + payload.size
        val packet = ByteArray(totalLength)
        val buffer = ByteBuffer.wrap(packet)

        // IPv4 Header
        buffer.put(0x45.toByte()) // Version 4, IHL 5 (20 bytes)
        buffer.put(0.toByte())    // DSCP/ECN
        buffer.putShort(totalLength.toShort())
        buffer.putShort(0.toShort()) // Identification
        buffer.putShort(0x4000.toShort()) // Don't Fragment
        buffer.put(64.toByte()) // TTL
        buffer.put(IP_PROTOCOL_UDP.toByte())
        buffer.putShort(0.toShort()) // Checksum placeholder
        buffer.put(srcIp, 0, 4)
        buffer.put(dstIp, 0, 4)

        val ipChecksum = calculateInternetChecksum(packet, 0, IPV4_HEADER_LENGTH)
        buffer.putShort(10, ipChecksum)

        // UDP Header
        val udpLength = UDP_HEADER_LENGTH + payload.size
        buffer.putShort(srcPort.toShort())
        buffer.putShort(dstPort.toShort())
        buffer.putShort(udpLength.toShort())
        buffer.putShort(0.toShort()) // Optional for IPv4 UDP

        buffer.put(payload)
        return packet
    }

    /**
     * Builds an IPv6/UDP response packet with mandatory IPv6 UDP pseudo-header checksum.
     */
    fun buildIpv6UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLength = UDP_HEADER_LENGTH + payload.size
        val totalLength = IPV6_HEADER_LENGTH + udpLength
        val packet = ByteArray(totalLength)
        val buffer = ByteBuffer.wrap(packet)

        // IPv6 Header (40 bytes)
        buffer.putInt(0x60000000) // Version 6, Traffic Class 0, Flow Label 0
        buffer.putShort(udpLength.toShort()) // Payload Length
        buffer.put(IP_PROTOCOL_UDP.toByte()) // Next Header = UDP
        buffer.put(64.toByte()) // Hop Limit
        buffer.put(srcIp, 0, 16)
        buffer.put(dstIp, 0, 16)

        // UDP Header
        buffer.putShort(srcPort.toShort())
        buffer.putShort(dstPort.toShort())
        buffer.putShort(udpLength.toShort())
        buffer.putShort(0.toShort()) // Checksum placeholder

        buffer.put(payload)

        // IPv6 UDP checksum is mandatory (RFC 8200)
        val udpChecksum = calculateIpv6UdpChecksum(srcIp, dstIp, packet, IPV6_HEADER_LENGTH, udpLength)
        // RFC 768: if computed checksum is 0x0000, transmit as 0xFFFF
        val finalChecksum = if (udpChecksum.toInt() == 0) 0xFFFF.toShort() else udpChecksum
        buffer.putShort(IPV6_HEADER_LENGTH + 6, finalChecksum)

        return packet
    }

    /**
     * Normalizes user-entered domains (strips schemes, paths, queries, ports, wildcards, trailing dots).
     * Returns null if the input does not look like a valid domain name.
     */
    fun normalizeDomain(raw: String): String? {
        var value = raw.trim().lowercase(Locale.ROOT)
        if (value.isEmpty()) return null

        // Strip scheme (e.g. https://)
        val schemeIdx = value.indexOf("://")
        if (schemeIdx != -1) {
            value = value.substring(schemeIdx + 3)
        }

        // Strip path, query, fragment
        val pathIdx = value.indexOfFirst { it == '/' || it == '?' || it == '#' }
        if (pathIdx != -1) {
            value = value.substring(0, pathIdx)
        }

        // Strip optional userinfo (user@host)
        val atIdx = value.lastIndexOf('@')
        if (atIdx != -1) {
            value = value.substring(atIdx + 1)
        }

        // Strip port (:443)
        val colonIdx = value.lastIndexOf(':')
        if (colonIdx != -1) {
            val portPart = value.substring(colonIdx + 1)
            if (portPart.all { it.isDigit() }) {
                value = value.substring(0, colonIdx)
            } else {
                return null
            }
        }

        // Strip leading wildcard (*.example.com) and leading/trailing dots
        while (value.startsWith("*.")) {
            value = value.substring(2)
        }
        value = value.trim('.')

        if (value.isEmpty() || value.length > 253 || !value.contains('.')) {
            return null
        }

        val labels = value.split('.')
        if (labels.any { it.isEmpty() || !DOMAIN_LABEL_REGEX.matches(it) }) {
            return null
        }
        // TLD must not be purely numeric
        if (labels.last().all { it.isDigit() }) {
            return null
        }

        return value
    }

    fun readUInt16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }

    fun readUInt32(buf: ByteArray, offset: Int): Long {
        return ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)
    }

    fun calculateInternetChecksum(buf: ByteArray, offset: Int, length: Int): Short {
        var sum = 0
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while (sum ushr 16 != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toShort()
    }

    fun calculateIpv6UdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        udpPacket: ByteArray,
        udpOffset: Int,
        udpLength: Int
    ): Short {
        var sum = 0

        // Source IPv6 address (16 bytes)
        var i = 0
        while (i < 16) {
            sum += ((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)
            i += 2
        }
        // Destination IPv6 address (16 bytes)
        i = 0
        while (i < 16) {
            sum += ((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)
            i += 2
        }
        // Pseudo-header: UDP length (32-bit) + Next Header (17)
        sum += (udpLength ushr 16) and 0xFFFF
        sum += udpLength and 0xFFFF
        sum += IP_PROTOCOL_UDP

        // UDP header + payload
        i = udpOffset
        val end = udpOffset + udpLength
        while (i + 1 < end) {
            sum += ((udpPacket[i].toInt() and 0xFF) shl 8) or (udpPacket[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (udpPacket[i].toInt() and 0xFF) shl 8
        }

        while (sum ushr 16 != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toShort()
    }
}
