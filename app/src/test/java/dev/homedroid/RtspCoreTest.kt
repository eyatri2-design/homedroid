package dev.homedroid

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class RtspCoreTest {
    @Test fun validateSettingsDefaultsAndAutoPassword() {
        val s = RtspCore.validateSettings(
            enabled = true, port = 8554, cameraId = "0", path = "live",
            username = "homedroid", password = "", existingPassword = "",
            validCameraIds = listOf("0", "1"), reservedPorts = setOf(8800, 8022),
        )
        assertTrue(s.enabled)
        assertEquals(8554, s.port)
        assertEquals("0", s.cameraId)
        assertEquals("live", s.path)
        assertEquals("homedroid", s.username)
        assertEquals(16, s.password.length)
    }

    @Test fun validateSettingsKeepsExistingPasswordWhenBlank() {
        val s = RtspCore.validateSettings(
            enabled = true, port = 8555, cameraId = "1", path = "/front_cam/",
            username = "viewer", password = "", existingPassword = "existing-secret-pw",
            validCameraIds = listOf("0", "1"),
        )
        assertEquals("existing-secret-pw", s.password)
        assertEquals("front_cam", s.path)
    }

    @Test(expected = IllegalArgumentException::class)
    fun validateSettingsRejectsLowPort() {
        RtspCore.validateSettings(true, 554, "0", "live", "user", "password12", "", listOf("0"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun validateSettingsRejectsReservedPort() {
        RtspCore.validateSettings(true, 8800, "0", "live", "user", "password12", "", listOf("0"), setOf(8800))
    }

    @Test(expected = IllegalArgumentException::class)
    fun validateSettingsRejectsShortPassword() {
        RtspCore.validateSettings(true, 8554, "0", "live", "user", "short", "", listOf("0"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun validateSettingsRejectsBadPath() {
        RtspCore.validateSettings(true, 8554, "0", "../secret", "user", "password12", "", listOf("0"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun validateSettingsRejectsColonInUsername() {
        RtspCore.validateSettings(true, 8554, "0", "live", "bad:user", "password12", "", listOf("0"))
    }

    @Test fun streamUrlFormatsIpv4AndIpv6() {
        assertEquals("rtsp://192.168.1.20:8554/live", RtspCore.streamUrl("192.168.1.20", 8554, "live"))
        assertEquals("rtsp://[fe80::1]:8554/cam1", RtspCore.streamUrl("fe80::1", 8554, "/cam1/"))
    }

    @Test fun parseRequestLineAndHeaders() {
        val line = RtspCore.parseRequestLine("DESCRIBE rtsp://192.168.1.20:8554/live RTSP/1.0\r\n")
        assertNotNull(line)
        assertEquals("DESCRIBE", line!!.first)
        assertEquals("rtsp://192.168.1.20:8554/live", line.second)
        assertEquals("RTSP/1.0", line.third)

        val headers = RtspCore.parseHeaders(listOf("CSeq: 3", "Accept: application/sdp"))
        assertNotNull(headers)
        val req = RtspCore.ParsedRequest(line.first, line.second, line.third, headers!!)
        assertEquals("3", req.cseq)
        assertEquals("application/sdp", req.header("accept"))

        assertNull(RtspCore.parseRequestLine("GET / HTTP/1.1"))
        assertNull(RtspCore.parseHeaders(listOf("MalformedHeader")))
    }

    @Test fun streamPathMatchingHandlesTrackControlAndQueries() {
        assertTrue(RtspCore.matchesStreamPath("rtsp://192.168.1.20:8554/live", "live"))
        assertTrue(RtspCore.matchesStreamPath("rtsp://192.168.1.20:8554/live/", "live"))
        assertTrue(RtspCore.matchesStreamPath("rtsp://192.168.1.20:8554/live/trackID=0?foo=1", "live"))
        assertFalse(RtspCore.matchesStreamPath("rtsp://192.168.1.20:8554/other", "live"))
    }

    @Test fun parseInterleavedChannelsAcceptsTcpAndRejectsUdpOnly() {
        assertEquals(0 to 1, RtspCore.parseInterleavedChannels("RTP/AVP/TCP;unicast;interleaved=0-1"))
        assertEquals(2 to 3, RtspCore.parseInterleavedChannels("RTP/AVP/TCP;interleaved=2-3"))
        assertEquals(0 to 1, RtspCore.parseInterleavedChannels("RTP/AVP;unicast;client_port=5000-5001, RTP/AVP/TCP;unicast"))
        assertNull(RtspCore.parseInterleavedChannels("RTP/AVP;unicast;client_port=5000-5001"))
        assertNull(RtspCore.parseInterleavedChannels("RTP/AVP/TCP;interleaved=256-257"))
        assertNull(RtspCore.parseInterleavedChannels("RTP/AVP/TCP;interleaved=0-0"))
    }

    @Test fun verifyBasicAndDigestAuthorization() {
        val nonces = RtspCore.NonceStore()
        val nonce = nonces.issue(1_000L)
        val basic = "Basic " + Base64.getEncoder().encodeToString("homedroid:supersecret".toByteArray(Charsets.UTF_8))
        assertTrue(RtspCore.verifyAuthorization(basic, "DESCRIBE", "homedroid", "supersecret") { nonces.isValid(it, 2_000L) })
        assertFalse(RtspCore.verifyAuthorization(basic, "DESCRIBE", "homedroid", "wrong") { nonces.isValid(it, 2_000L) })

        val uri = "rtsp://192.168.1.20:8554/live"
        val ha1 = RtspCore.md5Hex("homedroid:${RtspCore.REALM}:supersecret")
        val ha2 = RtspCore.md5Hex("DESCRIBE:$uri")
        val resp = RtspCore.md5Hex("$ha1:$nonce:$ha2")
        val digest = """Digest username="homedroid", realm="${RtspCore.REALM}", nonce="$nonce", uri="$uri", response="$resp""""
        assertTrue(RtspCore.verifyAuthorization(digest, "DESCRIBE", "homedroid", "supersecret") { nonces.isValid(it, 2_000L) })
        assertFalse(RtspCore.verifyAuthorization(digest, "PLAY", "homedroid", "supersecret") { nonces.isValid(it, 2_000L) })
        assertFalse(RtspCore.verifyAuthorization(digest, "DESCRIBE", "homedroid", "supersecret") { nonces.isValid(it, 400_000L) })
    }

    @Test fun authThrottleBlocksAfterRepeatedFailures() {
        val throttle = RtspCore.AuthThrottle(maxFailures = 3, windowMs = 10_000L, blockMs = 20_000L)
        repeat(2) {
            throttle.recordFailure("10.0.0.5", 1_000L)
            assertFalse(throttle.isBlocked("10.0.0.5", 1_000L))
        }
        throttle.recordFailure("10.0.0.5", 1_000L)
        assertTrue(throttle.isBlocked("10.0.0.5", 5_000L))
        assertFalse(throttle.isBlocked("10.0.0.6", 5_000L))
        assertFalse(throttle.isBlocked("10.0.0.5", 25_000L))
    }

    @Test fun splitNalUnitsHandlesThreeAndFourByteStartCodes() {
        val stream = byteArrayOf(
            0, 0, 0, 1, 0x67, 0x42, 0xC0.toByte(), 0x1E,
            0, 0, 1, 0x68, 0xCE.toByte(), 0x3C,
            0, 0, 0, 1, 0x65, 1, 2, 3,
        )
        val nals = RtspCore.splitNalUnits(stream)
        assertEquals(3, nals.size)
        assertEquals(RtspCore.NAL_SPS, RtspCore.nalType(nals[0]))
        assertEquals(RtspCore.NAL_PPS, RtspCore.nalType(nals[1]))
        assertEquals(RtspCore.NAL_IDR, RtspCore.nalType(nals[2]))
        assertEquals("42C01E", RtspCore.profileLevelId(nals[0]))
    }

    @Test fun buildSdpIncludesProfileAndSpropParameterSets() {
        val sps = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0xC0.toByte(), 0x1E)
        val pps = byteArrayOf(0, 0, 1, 0x68, 0xCE.toByte(), 0x3C)
        val sdp = RtspCore.buildSdp("192.168.1.20", 42L, "live", sps, pps)
        assertTrue(sdp.contains("v=0\r\n"))
        assertTrue(sdp.contains("profile-level-id=42C01E"))
        assertTrue(sdp.contains("sprop-parameter-sets="))
        assertTrue(sdp.contains("a=control:${RtspCore.VIDEO_TRACK_ID}\r\n"))
        assertFalse(sdp.contains("000001"))
    }

    @Test fun packetizeNalUnitHandlesSingleAndFuAFragments() {
        val small = byteArrayOf(0x65, 1, 2, 3)
        val single = RtspCore.packetizeNalUnit(small, maxPayload = 10, isLastInAccessUnit = true)
        assertEquals(1, single.size)
        assertTrue(single[0].marker)
        assertArrayEquals(small, single[0].payload)

        val large = ByteArray(25).also { it[0] = 0x65; for (i in 1 until it.size) it[i] = i.toByte() }
        val frags = RtspCore.packetizeNalUnit(large, maxPayload = 10, isLastInAccessUnit = true)
        assertEquals(3, frags.size)
        // FU indicator: NRI=3 (0x60) | 28 (0x1C) = 0x7C
        assertEquals(0x7C.toByte(), frags[0].payload[0])
        assertEquals((0x80 or 5).toByte(), frags[0].payload[1]) // S=1, E=0, type=5
        assertFalse(frags[0].marker)
        assertEquals(5.toByte(), frags[1].payload[1]) // S=0, E=0, type=5
        assertFalse(frags[1].marker)
        assertEquals((0x40 or 5).toByte(), frags[2].payload[1]) // S=0, E=1, type=5
        assertTrue(frags[2].marker)

        val reassembled = ByteArray(large.size)
        reassembled[0] = large[0]
        var pos = 1
        for (f in frags) {
            System.arraycopy(f.payload, 2, reassembled, pos, f.payload.size - 2)
            pos += f.payload.size - 2
        }
        assertArrayEquals(large, reassembled)
    }

    @Test fun buildInterleavedRtpPacketWritesHeaderAndSequence() {
        val packet = RtspCore.buildInterleavedRtpPacket(
            channel = 0, payload = byteArrayOf(0x65, 0xAA.toByte()),
            sequence = 0x0102, timestamp90k = 0x00010203L, ssrc = 0x11223344, marker = true,
        )
        assertEquals(18, packet.size)
        assertEquals('$'.code.toByte(), packet[0])
        assertEquals(0.toByte(), packet[1])
        assertEquals(0.toByte(), packet[2])
        assertEquals(14.toByte(), packet[3]) // 12 + 2
        assertEquals(0x80.toByte(), packet[4])
        assertEquals((0x80 or 96).toByte(), packet[5])
        assertEquals(0x01.toByte(), packet[6])
        assertEquals(0x02.toByte(), packet[7])
        assertEquals(0x11.toByte(), packet[12])
        assertEquals(0x44.toByte(), packet[15])
        assertEquals(0xAA.toByte(), packet[17])
        assertNotEquals(packet[6], packet[7])
    }
}
