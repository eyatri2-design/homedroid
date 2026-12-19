package dev.homedroid

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale

/**
 * Pure RTSP/1.0 protocol helpers (RFC 2326, RFC 4566, RFC 6184, RFC 2617).
 * Zero Android imports so validation, auth, SDP, and RTP packetization are JVM unit-tested.
 */
object RtspCore {
    const val DEFAULT_PORT = 8554
    const val DEFAULT_USERNAME = "homedroid"
    const val DEFAULT_PATH = "live"
    const val REALM = "Homedroid IPCam"
    const val MAX_CLIENTS = 4
    const val MAX_HEADER_LINE = 4096
    const val MAX_HEADERS = 64
    const val MAX_CONTENT_LENGTH = 64 * 1024
    const val DEFAULT_MAX_RTP_PAYLOAD = 1400
    const val VIDEO_TRACK_ID = "trackID=0"
    const val VIDEO_PAYLOAD_TYPE = 96

    const val NAL_IDR = 5
    const val NAL_SPS = 7
    const val NAL_PPS = 8
    const val NAL_AUD = 9

    private const val PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    private val PATH_REGEX = Regex("^[A-Za-z0-9_-]{1,32}$")
    private val USER_REGEX = Regex("^[^\\r\\n\\t:]{1,64}$")
    private val INTERLEAVED_REGEX = Regex("interleaved=([0-9]{1,3})(?:-([0-9]{1,3}))?", RegexOption.IGNORE_CASE)
    private val DIGEST_PARAM_REGEX = Regex("([A-Za-z0-9_-]+)\\s*=\\s*(?:\"([^\"]*)\"|([^,\\s]+))")
    private val RANDOM = SecureRandom()

    data class Settings(
        val enabled: Boolean = false,
        val port: Int = DEFAULT_PORT,
        val cameraId: String = "0",
        val path: String = DEFAULT_PATH,
        val username: String = DEFAULT_USERNAME,
        val password: String = "",
    )

    data class ParsedRequest(
        val method: String,
        val uri: String,
        val version: String,
        val headers: Map<String, String>,
        val body: ByteArray = ByteArray(0),
    ) {
        fun header(name: String): String? = headers[name.lowercase(Locale.ROOT)]
        val cseq: String get() = header("cseq")?.trim().orEmpty().ifEmpty { "0" }
        val session: String? get() = header("session")?.substringBefore(';')?.trim()?.takeIf { it.isNotEmpty() }
        val transport: String? get() = header("transport")
        val authorization: String? get() = header("authorization")
    }

    data class RtpFragment(val marker: Boolean, val payload: ByteArray)

    fun generatePassword(length: Int = 16): String =
        buildString(length) {
            repeat(length) { append(PASSWORD_ALPHABET[RANDOM.nextInt(PASSWORD_ALPHABET.length)]) }
        }

    fun generateToken(bytes: Int = 16): String =
        ByteArray(bytes).also(RANDOM::nextBytes).joinToString("") { "%02x".format(it) }

    fun validateSettings(
        enabled: Boolean,
        port: Int,
        cameraId: String,
        path: String,
        username: String,
        password: String,
        existingPassword: String,
        validCameraIds: Collection<String>,
        reservedPorts: Set<Int> = emptySet(),
    ): Settings {
        require(port in 1024..65535) { "RTSP port must be between 1024 and 65535" }
        require(port !in reservedPorts) { "RTSP port $port is already used by another Homedroid service" }
        val cleanCam = cameraId.trim()
        require(cleanCam in validCameraIds) { "Unknown camera" }
        val cleanPath = path.trim().trim('/').ifEmpty { DEFAULT_PATH }
        require(PATH_REGEX.matches(cleanPath)) { "RTSP path may only contain letters, numbers, dashes and underscores (1–32 characters)" }
        val cleanUser = username.trim()
        require(USER_REGEX.matches(cleanUser)) { "RTSP username must be 1–64 characters and cannot contain colons" }
        val finalPassword = when {
            password.isNotEmpty() -> {
                require(password.length in 8..128) { "RTSP password must be 8–128 characters" }
                require('\r' !in password && '\n' !in password) { "RTSP password cannot contain line breaks" }
                password
            }
            existingPassword.isNotEmpty() -> existingPassword
            enabled -> generatePassword()
            else -> ""
        }
        return Settings(enabled, port, cleanCam, cleanPath, cleanUser, finalPassword)
    }

    fun streamUrl(host: String, port: Int, path: String = DEFAULT_PATH): String {
        val cleanHost = host.trim().trimStart('[').trimEnd(']')
        val formattedHost = if (':' in cleanHost) "[$cleanHost]" else cleanHost
        val cleanPath = path.trim().trim('/').ifEmpty { DEFAULT_PATH }
        return "rtsp://$formattedHost:$port/$cleanPath"
    }

    fun parseRequestLine(line: String): Triple<String, String, String>? {
        val parts = line.trimEnd('\r', '\n').split(' ')
        if (parts.size != 3) return null
        val (method, uri, version) = parts
        if (method.isEmpty() || !method.all { it in 'A'..'Z' || it == '_' }) return null
        if (uri.isEmpty() || uri.length > MAX_HEADER_LINE) return null
        if (!version.startsWith("RTSP/1.")) return null
        return Triple(method, uri, version)
    }

    fun parseHeaders(lines: List<String>): Map<String, String>? {
        if (lines.size > MAX_HEADERS) return null
        val map = LinkedHashMap<String, String>()
        for (raw in lines) {
            if (raw.length > MAX_HEADER_LINE) return null
            val idx = raw.indexOf(':')
            if (idx <= 0) return null
            val name = raw.substring(0, idx).trim().lowercase(Locale.ROOT)
            if (name.isEmpty()) return null
            val value = raw.substring(idx + 1).trim()
            map[name] = value
        }
        return map
    }

    fun extractPath(uri: String): String {
        val trimmed = uri.trim()
        if (trimmed == "*") return "*"
        val withoutScheme = if (trimmed.startsWith("rtsp://", ignoreCase = true) ||
            trimmed.startsWith("rtsps://", ignoreCase = true)
        ) {
            val afterScheme = trimmed.substringAfter("://")
            val slash = afterScheme.indexOf('/')
            if (slash >= 0) afterScheme.substring(slash) else "/"
        } else {
            trimmed
        }
        val clean = withoutScheme.substringBefore('?').substringBefore('#')
        return if (clean.startsWith('/')) clean else "/$clean"
    }

    fun matchesStreamPath(uri: String, streamPath: String): Boolean {
        val cleanStream = "/" + streamPath.trim().trim('/')
        val req = extractPath(uri).trimEnd('/')
        val normalized = if (req.isEmpty()) "/" else req
        return normalized == cleanStream || normalized == "$cleanStream/$VIDEO_TRACK_ID"
    }

    fun parseInterleavedChannels(transport: String?): Pair<Int, Int>? {
        if (transport.isNullOrBlank()) return null
        val options = transport.split(',').map { it.trim() }
        for (opt in options) {
            if (!opt.uppercase(Locale.ROOT).startsWith("RTP/AVP/TCP")) continue
            val match = INTERLEAVED_REGEX.find(opt) ?: return 0 to 1
            val rtp = match.groupValues[1].toIntOrNull() ?: return null
            val rtcp = match.groupValues[2].takeIf { it.isNotEmpty() }?.toIntOrNull() ?: (rtp + 1)
            if (rtp !in 0..255 || rtcp !in 0..255 || rtp == rtcp) return null
            return rtp to rtcp
        }
        return null
    }

    fun digestChallenge(nonce: String, stale: Boolean = false): String =
        buildString {
            append("Digest realm=\"").append(REALM).append("\", nonce=\"").append(nonce).append('"')
            if (stale) append(", stale=TRUE")
        }

    fun basicChallenge(): String = "Basic realm=\"$REALM\""

    fun verifyAuthorization(
        header: String?,
        method: String,
        expectedUser: String,
        expectedPassword: String,
        isValidNonce: (String) -> Boolean,
    ): Boolean {
        if (header.isNullOrBlank() || expectedPassword.isEmpty()) return false
        val trimmed = header.trim()
        return when {
            trimmed.startsWith("Basic ", ignoreCase = true) -> {
                val encoded = trimmed.substring(6).trim()
                val decoded = try {
                    String(Base64.getDecoder().decode(encoded), Charsets.UTF_8)
                } catch (_: IllegalArgumentException) {
                    return false
                }
                val sep = decoded.indexOf(':')
                if (sep < 0) return false
                constantTimeEquals(decoded.substring(0, sep), expectedUser) &&
                    constantTimeEquals(decoded.substring(sep + 1), expectedPassword)
            }
            trimmed.startsWith("Digest ", ignoreCase = true) -> {
                val params = HashMap<String, String>()
                for (m in DIGEST_PARAM_REGEX.findAll(trimmed.substring(7))) {
                    val key = m.groupValues[1].lowercase(Locale.ROOT)
                    val value = if (m.groupValues[2].isNotEmpty() || m.groupValues[3].isEmpty()) m.groupValues[2] else m.groupValues[3]
                    params[key] = value
                }
                val user = params["username"] ?: return false
                val realm = params["realm"] ?: return false
                val nonce = params["nonce"] ?: return false
                val uri = params["uri"] ?: return false
                val response = params["response"]?.lowercase(Locale.ROOT) ?: return false
                if (!constantTimeEquals(user, expectedUser)) return false
                if (realm != REALM || !isValidNonce(nonce)) return false
                val ha1 = md5Hex("$expectedUser:$REALM:$expectedPassword")
                val ha2 = md5Hex("$method:$uri")
                val expected = md5Hex("$ha1:$nonce:$ha2")
                constantTimeEquals(response, expected)
            }
            else -> false
        }
    }

    fun constantTimeEquals(a: String, b: String): Boolean =
        MessageDigest.isEqual(a.toByteArray(Charsets.UTF_8), b.toByteArray(Charsets.UTF_8))

    fun md5Hex(input: String): String =
        MessageDigest.getInstance("MD5").digest(input.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    fun stripStartCode(nal: ByteArray): ByteArray = when {
        nal.size >= 4 && nal[0] == 0.toByte() && nal[1] == 0.toByte() && nal[2] == 0.toByte() && nal[3] == 1.toByte() ->
            nal.copyOfRange(4, nal.size)
        nal.size >= 3 && nal[0] == 0.toByte() && nal[1] == 0.toByte() && nal[2] == 1.toByte() ->
            nal.copyOfRange(3, nal.size)
        else -> nal
    }

    /** Splits an Annex-B H.264 byte stream into individual NAL units without start codes. */
    fun splitNalUnits(data: ByteArray): List<ByteArray> {
        val result = ArrayList<ByteArray>()
        var i = 0
        var nalStart = -1
        while (i < data.size) {
            val startCodeLen = when {
                i + 3 < data.size && data[i] == 0.toByte() && data[i + 1] == 0.toByte() && data[i + 2] == 0.toByte() && data[i + 3] == 1.toByte() -> 4
                i + 2 < data.size && data[i] == 0.toByte() && data[i + 1] == 0.toByte() && data[i + 2] == 1.toByte() -> 3
                else -> 0
            }
            if (startCodeLen > 0) {
                if (nalStart >= 0 && i > nalStart) {
                    result.add(data.copyOfRange(nalStart, i))
                }
                i += startCodeLen
                nalStart = i
            } else {
                i++
            }
        }
        if (nalStart >= 0 && nalStart < data.size) {
            result.add(data.copyOfRange(nalStart, data.size))
        } else if (nalStart < 0 && data.isNotEmpty()) {
            // Single raw NAL unit without a start code prefix.
            result.add(data.copyOf())
        }
        return result.filter { it.isNotEmpty() }
    }

    fun nalType(nal: ByteArray): Int = if (nal.isEmpty()) -1 else (nal[0].toInt() and 0x1F)

    fun profileLevelId(sps: ByteArray?): String {
        val clean = sps?.let(::stripStartCode) ?: return "42001F"
        if (clean.size < 4) return "42001F"
        return "%02X%02X%02X".format(clean[1].toInt() and 0xFF, clean[2].toInt() and 0xFF, clean[3].toInt() and 0xFF)
    }

    fun buildSdp(
        host: String,
        sessionId: Long,
        streamPath: String = DEFAULT_PATH,
        sps: ByteArray? = null,
        pps: ByteArray? = null,
    ): String {
        val cleanHost = host.trim().trimStart('[').trimEnd(']').ifEmpty { "0.0.0.0" }
        val addrType = if (':' in cleanHost) "IP6" else "IP4"
        val cleanSps = sps?.let(::stripStartCode)?.takeIf { it.isNotEmpty() }
        val cleanPps = pps?.let(::stripStartCode)?.takeIf { it.isNotEmpty() }
        val enc = Base64.getEncoder()
        val fmtp = buildString {
            append("packetization-mode=1;profile-level-id=").append(profileLevelId(cleanSps))
            if (cleanSps != null && cleanPps != null) {
                append(";sprop-parameter-sets=")
                append(enc.encodeToString(cleanSps)).append(',').append(enc.encodeToString(cleanPps))
            }
        }
        return listOf(
            "v=0",
            "o=- $sessionId 1 IN $addrType $cleanHost",
            "s=Homedroid IPCam ($streamPath)",
            "t=0 0",
            "a=control:*",
            "m=video 0 RTP/AVP $VIDEO_PAYLOAD_TYPE",
            "c=IN IP4 0.0.0.0",
            "a=rtpmap:$VIDEO_PAYLOAD_TYPE H264/90000",
            "a=fmtp:$VIDEO_PAYLOAD_TYPE $fmtp",
            "a=control:$VIDEO_TRACK_ID",
        ).joinToString("\r\n", postfix = "\r\n")
    }

    /**
     * Packetizes a single H.264 NAL unit (without start code) according to RFC 6184:
     * single NAL unit packet when it fits, or FU-A fragmentation when larger than [maxPayload].
     */
    fun packetizeNalUnit(
        nal: ByteArray,
        maxPayload: Int = DEFAULT_MAX_RTP_PAYLOAD,
        isLastInAccessUnit: Boolean = true,
    ): List<RtpFragment> {
        require(maxPayload >= 2) { "maxPayload must be at least 2" }
        if (nal.isEmpty()) return emptyList()
        if (nal.size <= maxPayload) {
            return listOf(RtpFragment(isLastInAccessUnit, nal))
        }
        val header = nal[0].toInt() and 0xFF
        val fuIndicator = ((header and 0xE0) or 28).toByte()
        val typeBits = header and 0x1F
        val chunkSize = maxPayload - 2
        val fragments = ArrayList<RtpFragment>()
        var offset = 1
        while (offset < nal.size) {
            val end = minOf(offset + chunkSize, nal.size)
            val isStart = offset == 1
            val isEnd = end == nal.size
            val fuHeader = ((if (isStart) 0x80 else 0) or (if (isEnd) 0x40 else 0) or typeBits).toByte()
            val payload = ByteArray(2 + (end - offset))
            payload[0] = fuIndicator
            payload[1] = fuHeader
            System.arraycopy(nal, offset, payload, 2, end - offset)
            fragments.add(RtpFragment(isEnd && isLastInAccessUnit, payload))
            offset = end
        }
        return fragments
    }

    /** Builds a complete RTSP TCP interleaved frame (4-byte '$' header + 12-byte RTP header + payload). */
    fun buildInterleavedRtpPacket(
        channel: Int,
        payload: ByteArray,
        sequence: Int,
        timestamp90k: Long,
        ssrc: Int,
        marker: Boolean,
        payloadType: Int = VIDEO_PAYLOAD_TYPE,
    ): ByteArray {
        val rtpLen = 12 + payload.size
        require(rtpLen <= 0xFFFF) { "RTP packet exceeds TCP interleaved frame size" }
        val out = ByteArray(4 + rtpLen)
        out[0] = '$'.code.toByte()
        out[1] = (channel and 0xFF).toByte()
        out[2] = ((rtpLen ushr 8) and 0xFF).toByte()
        out[3] = (rtpLen and 0xFF).toByte()

        out[4] = 0x80.toByte() // V=2, P=0, X=0, CC=0
        out[5] = ((if (marker) 0x80 else 0) or (payloadType and 0x7F)).toByte()
        out[6] = ((sequence ushr 8) and 0xFF).toByte()
        out[7] = (sequence and 0xFF).toByte()
        val ts = timestamp90k.toInt()
        out[8] = ((ts ushr 24) and 0xFF).toByte()
        out[9] = ((ts ushr 16) and 0xFF).toByte()
        out[10] = ((ts ushr 8) and 0xFF).toByte()
        out[11] = (ts and 0xFF).toByte()
        out[12] = ((ssrc ushr 24) and 0xFF).toByte()
        out[13] = ((ssrc ushr 16) and 0xFF).toByte()
        out[14] = ((ssrc ushr 8) and 0xFF).toByte()
        out[15] = (ssrc and 0xFF).toByte()
        System.arraycopy(payload, 0, out, 16, payload.size)
        return out
    }

    fun formatResponse(
        statusCode: Int,
        reason: String,
        cseq: String,
        headers: List<Pair<String, String>> = emptyList(),
        body: ByteArray = ByteArray(0),
    ): ByteArray {
        val head = buildString {
            append("RTSP/1.0 ").append(statusCode).append(' ').append(reason).append("\r\n")
            append("CSeq: ").append(cseq).append("\r\n")
            append("Server: Homedroid-IPCam/1.0\r\n")
            for ((k, v) in headers) append(k).append(": ").append(v).append("\r\n")
            if (body.isNotEmpty()) append("Content-Length: ").append(body.size).append("\r\n")
            append("\r\n")
        }.toByteArray(Charsets.US_ASCII)
        return if (body.isEmpty()) head else head + body
    }

    /** Bounded store of recent Digest nonces to avoid unbounded memory growth. */
    class NonceStore(private val ttlMs: Long = 300_000L, private val maxEntries: Int = 128) {
        private val entries = LinkedHashMap<String, Long>()

        @Synchronized
        fun issue(nowMs: Long = System.currentTimeMillis()): String {
            prune(nowMs)
            val nonce = generateToken(16)
            entries[nonce] = nowMs + ttlMs
            while (entries.size > maxEntries) entries.remove(entries.keys.first())
            return nonce
        }

        @Synchronized
        fun isValid(nonce: String, nowMs: Long = System.currentTimeMillis()): Boolean {
            prune(nowMs)
            val expiry = entries[nonce] ?: return false
            return expiry >= nowMs
        }

        private fun prune(nowMs: Long) {
            val it = entries.entries.iterator()
            while (it.hasNext()) {
                if (it.next().value < nowMs) it.remove()
            }
        }
    }

    /** Lightweight per-IP failed authentication throttle for LAN brute-force protection. */
    class AuthThrottle(
        private val maxFailures: Int = 8,
        private val windowMs: Long = 60_000L,
        private val blockMs: Long = 60_000L,
        private val maxIps: Int = 64,
    ) {
        private data class Entry(var failures: Int, var windowStart: Long, var blockedUntil: Long)
        private val entries = LinkedHashMap<String, Entry>()

        @Synchronized
        fun isBlocked(ip: String, nowMs: Long = System.currentTimeMillis()): Boolean {
            val e = entries[ip] ?: return false
            if (e.blockedUntil > nowMs) return true
            if (nowMs - e.windowStart > windowMs) entries.remove(ip)
            return false
        }

        @Synchronized
        fun recordFailure(ip: String, nowMs: Long = System.currentTimeMillis()) {
            val e = entries[ip]
            if (e == null || nowMs - e.windowStart > windowMs) {
                while (entries.size >= maxIps) entries.remove(entries.keys.first())
                entries[ip] = Entry(1, nowMs, 0L)
                return
            }
            e.failures++
            if (e.failures >= maxFailures) e.blockedUntil = nowMs + blockMs
        }

        @Synchronized
        fun recordSuccess(ip: String) {
            entries.remove(ip)
        }
    }
}
