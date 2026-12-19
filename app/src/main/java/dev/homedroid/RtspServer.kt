package dev.homedroid

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.os.Bundle
import android.os.Handler
import android.view.Surface
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Lightweight RTSP/1.0 server serving live H.264 video over TCP interleaved RTP.
 * Clients connect on demand; [onDemandChanged] tells [CameraService] when to keep
 * an H.264 encoder active so zero camera power is used while nobody is watching.
 */
class RtspServer(
    private val settingsProvider: () -> RtspCore.Settings,
    private val hostProvider: () -> String,
    private val onDemandChanged: (Boolean) -> Unit,
    private val onKeyFrameNeeded: () -> Unit,
    private val onStateChanged: () -> Unit,
) {
    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var acceptThread: Thread? = null
    @Volatile private var running = false
    @Volatile var lastError: String? = null
        private set
    @Volatile var boundPort: Int = 0
        private set

    private val clients = CopyOnWriteArrayList<ClientSession>()
    private val nonces = RtspCore.NonceStore()
    private val throttle = RtspCore.AuthThrottle()
    private val random = SecureRandom()
    private val configLock = Object()
    @Volatile private var cachedSps: ByteArray? = null
    @Volatile private var cachedPps: ByteArray? = null
    private val demandActive = AtomicBoolean(false)

    val isRunning: Boolean get() = running
    val activeClients: Int get() = clients.count { it.playing }
    val hasDemand: Boolean get() = demandActive.get()

    @Synchronized
    fun start(settings: RtspCore.Settings) {
        stop()
        if (!settings.enabled) return
        lastError = null
        try {
            val ss = ServerSocket(settings.port, 8, InetAddress.getByName("0.0.0.0")).apply {
                reuseAddress = true
            }
            serverSocket = ss
            boundPort = ss.localPort
            running = true
            val thread = Thread({ acceptLoop(ss) }, "ipcam-rtsp-accept").apply {
                isDaemon = true
                start()
            }
            acceptThread = thread
            onStateChanged()
        } catch (e: Exception) {
            lastError = "RTSP server could not listen on port ${settings.port}: ${e.message}"
            boundPort = 0
            running = false
            onStateChanged()
        }
    }

    @Synchronized
    fun stop() {
        val wasRunning = running || serverSocket != null
        running = false
        boundPort = 0
        runCatching { serverSocket?.close() }
        serverSocket = null
        acceptThread = null
        clients.forEach { it.close() }
        clients.clear()
        synchronized(configLock) {
            cachedSps = null
            cachedPps = null
            configLock.notifyAll()
        }
        updateDemand(false)
        if (wasRunning) onStateChanged()
    }

    /** Disconnects active clients and records a camera/encoder error without restarting the listener. */
    fun disconnectClients(reason: String) {
        lastError = reason
        clients.forEach { it.close() }
        clients.clear()
        updateDemand(false)
        onStateChanged()
    }

    /** Clears cached codec configuration when the camera restarts or switches resolution. */
    fun resetCodecConfig() {
        synchronized(configLock) {
            cachedSps = null
            cachedPps = null
        }
    }

    /** Stores SPS/PPS emitted by [MediaCodec] (`csd-0`/`csd-1` or in-band config NAL units). */
    fun onCodecConfig(sps: ByteArray?, pps: ByteArray?) {
        var updated = false
        synchronized(configLock) {
            if (sps != null && sps.isNotEmpty()) {
                cachedSps = RtspCore.stripStartCode(sps).copyOf()
                updated = true
            }
            if (pps != null && pps.isNotEmpty()) {
                cachedPps = RtspCore.stripStartCode(pps).copyOf()
                updated = true
            }
            if (cachedSps != null && cachedPps != null) configLock.notifyAll()
        }
        if (updated) onKeyFrameNeeded()
    }

    /** Extracts SPS/PPS from an Annex-B codec-config buffer (`BUFFER_FLAG_CODEC_CONFIG`). */
    fun onCodecConfigBuffer(data: ByteArray) {
        val nals = RtspCore.splitNalUnits(data)
        val sps = nals.firstOrNull { RtspCore.nalType(it) == RtspCore.NAL_SPS }
        val pps = nals.firstOrNull { RtspCore.nalType(it) == RtspCore.NAL_PPS }
        if (sps != null || pps != null) onCodecConfig(sps, pps)
    }

    /** Distributes one encoded H.264 access unit (Annex-B bytes) to all playing RTSP clients. */
    fun onEncodedFrame(data: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean) {
        if (clients.isEmpty() || data.isEmpty()) return
        val nals = RtspCore.splitNalUnits(data)
        if (nals.isEmpty()) return

        var sps = cachedSps
        var pps = cachedPps
        for (nal in nals) {
            when (RtspCore.nalType(nal)) {
                RtspCore.NAL_SPS -> sps = nal.copyOf()
                RtspCore.NAL_PPS -> pps = nal.copyOf()
            }
        }
        if (sps !== cachedSps || pps !== cachedPps) onCodecConfig(sps, pps)

        val unit = AccessUnit(nals, presentationTimeUs, isKeyFrame, sps, pps)
        for (client in clients) {
            if (client.playing) client.enqueue(unit)
        }
    }

    private fun acceptLoop(ss: ServerSocket) {
        while (running && !ss.isClosed) {
            val socket = try {
                ss.accept()
            } catch (_: SocketException) {
                break
            } catch (_: Exception) {
                if (!running) break
                continue
            }
            if (clients.size >= RtspCore.MAX_CLIENTS) {
                runCatching {
                    val out = socket.getOutputStream()
                    out.write(RtspCore.formatResponse(503, "Service Unavailable", "0"))
                    out.flush()
                    socket.close()
                }
                continue
            }
            val session = ClientSession(socket)
            clients.add(session)
            session.start()
        }
    }

    private fun removeClient(client: ClientSession) {
        clients.remove(client)
        updateDemand()
    }

    private fun updateDemand(forceValue: Boolean? = null) {
        val needed = forceValue ?: clients.any { it.needsEncoder }
        if (demandActive.getAndSet(needed) != needed) {
            onDemandChanged(needed)
            onStateChanged()
        }
    }

    private fun awaitCodecConfig(timeoutMs: Long): Pair<ByteArray?, ByteArray?> {
        val deadline = System.currentTimeMillis() + timeoutMs
        synchronized(configLock) {
            while ((cachedSps == null || cachedPps == null) && running) {
                val remain = deadline - System.currentTimeMillis()
                if (remain <= 0) break
                runCatching { configLock.wait(remain) }
            }
            return cachedSps to cachedPps
        }
    }

    private class AccessUnit(
        val nals: List<ByteArray>,
        val presentationTimeUs: Long,
        val isKeyFrame: Boolean,
        val sps: ByteArray?,
        val pps: ByteArray?,
    )

    private inner class ClientSession(private val socket: Socket) {
        private val closed = AtomicBoolean(false)
        @Volatile var playing = false
        @Volatile var describing = false
        val needsEncoder: Boolean get() = playing || describing

        private val sessionId = java.lang.Long.toHexString(random.nextLong() and Long.MAX_VALUE)
        private val ssrc = random.nextInt()
        private val seq = AtomicInteger(random.nextInt(0x10000))
        private val writeLock = Object()
        private val frameQueue = LinkedBlockingQueue<AccessUnit>(24)
        private var rtpChannel = 0
        private var rtcpChannel = 1
        private var waitingForKeyFrame = true
        private var baseTimeUs = -1L
        private var out: OutputStream? = null
        private var readerThread: Thread? = null
        private var writerThread: Thread? = null

        fun start() {
            socket.tcpNoDelay = true
            socket.soTimeout = 30_000
            readerThread = Thread(::readLoop, "ipcam-rtsp-client").apply {
                isDaemon = true
                start()
            }
        }

        fun enqueue(unit: AccessUnit) {
            if (closed.get() || !playing) return
            if (frameQueue.remainingCapacity() == 0) {
                // Slow client: drop queued frames and wait for the next IDR keyframe so decoding recovers cleanly.
                frameQueue.clear()
                waitingForKeyFrame = true
            }
            if (!frameQueue.offer(unit)) return
        }

        private fun readLoop() {
            val remoteIp = socket.inetAddress?.hostAddress.orEmpty()
            try {
                val input = BufferedInputStream(socket.getInputStream())
                val output = socket.getOutputStream()
                out = output
                while (!closed.get() && running) {
                    val req = readRequest(input) ?: break
                    handleRequest(req, remoteIp, output)
                }
            } catch (_: SocketTimeoutException) {
                // Idle timeout: release the client cleanly.
            } catch (_: Exception) {
                // Client disconnected.
            } finally {
                close()
            }
        }

        private fun writeLoop() {
            try {
                while (!closed.get() && running && playing) {
                    val unit = frameQueue.poll(500, TimeUnit.MILLISECONDS) ?: continue
                    if (waitingForKeyFrame) {
                        if (!unit.isKeyFrame) continue
                        waitingForKeyFrame = false
                        baseTimeUs = unit.presentationTimeUs
                    }
                    val ts90k = ((unit.presentationTimeUs - baseTimeUs).coerceAtLeast(0L) * 90L) / 1000L
                    val toSend = ArrayList<ByteArray>(unit.nals.size + 2)
                    val hasSps = unit.nals.any { RtspCore.nalType(it) == RtspCore.NAL_SPS }
                    val hasPps = unit.nals.any { RtspCore.nalType(it) == RtspCore.NAL_PPS }
                    if (unit.isKeyFrame) {
                        if (!hasSps && unit.sps != null) toSend.add(unit.sps)
                        if (!hasPps && unit.pps != null) toSend.add(unit.pps)
                    }
                    toSend.addAll(unit.nals)
                    synchronized(writeLock) {
                        val output = out ?: return
                        for (idx in toSend.indices) {
                            val isLast = idx == toSend.lastIndex
                            val fragments = RtspCore.packetizeNalUnit(
                                toSend[idx], RtspCore.DEFAULT_MAX_RTP_PAYLOAD, isLast,
                            )
                            for (frag in fragments) {
                                val pkt = RtspCore.buildInterleavedRtpPacket(
                                    channel = rtpChannel,
                                    payload = frag.payload,
                                    sequence = seq.getAndIncrement() and 0xFFFF,
                                    timestamp90k = ts90k,
                                    ssrc = ssrc,
                                    marker = frag.marker,
                                )
                                output.write(pkt)
                            }
                        }
                        output.flush()
                    }
                }
            } catch (_: Exception) {
                close()
            }
        }

        private fun handleRequest(req: RtspCore.ParsedRequest, remoteIp: String, output: OutputStream) {
            val settings = settingsProvider()
            if (!settings.enabled) {
                send(output, RtspCore.formatResponse(503, "Service Unavailable", req.cseq))
                close()
                return
            }
            if (req.method == "OPTIONS") {
                send(
                    output,
                    RtspCore.formatResponse(
                        200, "OK", req.cseq,
                        listOf("Public" to "OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN, GET_PARAMETER"),
                    ),
                )
                return
            }
            if (!authorize(req, remoteIp, settings, output)) return

            when (req.method) {
                "DESCRIBE" -> {
                    if (!RtspCore.matchesStreamPath(req.uri, settings.path)) {
                        send(output, RtspCore.formatResponse(404, "Stream Not Found", req.cseq))
                        return
                    }
                    describing = true
                    updateDemand()
                    val (sps, pps) = awaitCodecConfig(2_500L)
                    val host = socket.localAddress?.hostAddress?.takeIf { it != "0.0.0.0" && it != "::" }
                        ?: hostProvider()
                    val sdp = RtspCore.buildSdp(host, Math.abs(sessionId.hashCode().toLong()) + 1L, settings.path, sps, pps)
                        .toByteArray(Charsets.US_ASCII)
                    val base = RtspCore.streamUrl(host, settings.port, settings.path) + "/"
                    send(
                        output,
                        RtspCore.formatResponse(
                            200, "OK", req.cseq,
                            listOf("Content-Type" to "application/sdp", "Content-Base" to base),
                            sdp,
                        ),
                    )
                }
                "SETUP" -> {
                    if (!RtspCore.matchesStreamPath(req.uri, settings.path)) {
                        send(output, RtspCore.formatResponse(404, "Stream Not Found", req.cseq))
                        return
                    }
                    val channels = RtspCore.parseInterleavedChannels(req.transport)
                    if (channels == null) {
                        send(output, RtspCore.formatResponse(461, "Unsupported Transport", req.cseq))
                        return
                    }
                    rtpChannel = channels.first
                    rtcpChannel = channels.second
                    send(
                        output,
                        RtspCore.formatResponse(
                            200, "OK", req.cseq,
                            listOf(
                                "Transport" to "RTP/AVP/TCP;unicast;interleaved=$rtpChannel-$rtcpChannel",
                                "Session" to "$sessionId;timeout=30",
                            ),
                        ),
                    )
                }
                "PLAY" -> {
                    if (req.session != null && req.session != sessionId) {
                        send(output, RtspCore.formatResponse(454, "Session Not Found", req.cseq))
                        return
                    }
                    waitingForKeyFrame = true
                    frameQueue.clear()
                    playing = true
                    describing = false
                    updateDemand()
                    onKeyFrameNeeded()
                    if (writerThread == null) {
                        writerThread = Thread(::writeLoop, "ipcam-rtsp-writer").apply {
                            isDaemon = true
                            start()
                        }
                    }
                    send(
                        output,
                        RtspCore.formatResponse(
                            200, "OK", req.cseq,
                            listOf(
                                "Session" to sessionId,
                                "Range" to "npt=0.000-",
                            ),
                        ),
                    )
                }
                "PAUSE" -> {
                    playing = false
                    frameQueue.clear()
                    updateDemand()
                    send(output, RtspCore.formatResponse(200, "OK", req.cseq, listOf("Session" to sessionId)))
                }
                "GET_PARAMETER" -> {
                    send(output, RtspCore.formatResponse(200, "OK", req.cseq, listOf("Session" to sessionId)))
                }
                "TEARDOWN" -> {
                    send(output, RtspCore.formatResponse(200, "OK", req.cseq, listOf("Session" to sessionId)))
                    close()
                }
                else -> send(output, RtspCore.formatResponse(405, "Method Not Allowed", req.cseq))
            }
        }

        private fun authorize(
            req: RtspCore.ParsedRequest,
            remoteIp: String,
            settings: RtspCore.Settings,
            output: OutputStream,
        ): Boolean {
            if (throttle.isBlocked(remoteIp)) {
                send(
                    output,
                    RtspCore.formatResponse(
                        401, "Unauthorized", req.cseq,
                        listOf("WWW-Authenticate" to RtspCore.digestChallenge(nonces.issue())),
                    ),
                )
                return false
            }
            val ok = RtspCore.verifyAuthorization(
                req.authorization, req.method, settings.username, settings.password,
            ) { nonces.isValid(it) }
            if (ok) {
                throttle.recordSuccess(remoteIp)
                return true
            }
            if (!req.authorization.isNullOrBlank()) throttle.recordFailure(remoteIp)
            val nonce = nonces.issue()
            send(
                output,
                RtspCore.formatResponse(
                    401, "Unauthorized", req.cseq,
                    listOf(
                        "WWW-Authenticate" to RtspCore.digestChallenge(nonce),
                        "WWW-Authenticate" to RtspCore.basicChallenge(),
                    ),
                ),
            )
            return false
        }

        private fun send(output: OutputStream, bytes: ByteArray) {
            synchronized(writeLock) {
                output.write(bytes)
                output.flush()
            }
        }

        private fun readRequest(input: BufferedInputStream): RtspCore.ParsedRequest? {
            val requestLine = readLineSkippingInterleaved(input) ?: return null
            val parsed = RtspCore.parseRequestLine(requestLine) ?: return null
            val headerLines = ArrayList<String>()
            while (headerLines.size <= RtspCore.MAX_HEADERS) {
                val line = readLine(input) ?: return null
                if (line.isEmpty()) break
                headerLines.add(line)
            }
            val headers = RtspCore.parseHeaders(headerLines) ?: return null
            val length = headers["content-length"]?.toIntOrNull() ?: 0
            if (length < 0 || length > RtspCore.MAX_CONTENT_LENGTH) return null
            val body = if (length > 0) ByteArray(length) else ByteArray(0)
            var off = 0
            while (off < length) {
                val n = input.read(body, off, length - off)
                if (n < 0) return null
                off += n
            }
            return RtspCore.ParsedRequest(parsed.first, parsed.second, parsed.third, headers, body)
        }

        /** Skips any TCP interleaved RTCP packets (`$` + channel + 2-byte length + payload) before an RTSP line. */
        private fun readLineSkippingInterleaved(input: BufferedInputStream): String? {
            while (true) {
                input.mark(1)
                val first = input.read()
                if (first < 0) return null
                if (first == '$'.code) {
                    val channel = input.read()
                    val hi = input.read()
                    val lo = input.read()
                    if (channel < 0 || hi < 0 || lo < 0) return null
                    var skip = (hi shl 8) or lo
                    while (skip > 0) {
                        val n = input.skip(skip.toLong())
                        if (n <= 0) {
                            if (input.read() < 0) return null
                            skip--
                        } else {
                            skip -= n.toInt()
                        }
                    }
                    continue
                }
                input.reset()
                return readLine(input)
            }
        }

        private fun readLine(input: BufferedInputStream): String? {
            val buf = ByteArrayOutputStream()
            while (buf.size() < RtspCore.MAX_HEADER_LINE) {
                val b = input.read()
                if (b < 0) return if (buf.size() == 0) null else buf.toString("ISO-8859-1").trimEnd('\r')
                if (b == '\n'.code) return buf.toString("ISO-8859-1").trimEnd('\r')
                buf.write(b)
            }
            return null
        }

        fun close() {
            if (!closed.compareAndSet(false, true)) return
            playing = false
            describing = false
            frameQueue.clear()
            runCatching { socket.close() }
            removeClient(this)
        }
    }
}

/**
 * Standalone hardware H.264 encoder surface used when RTSP is active without [MotionRecorder].
 * Feeds encoded Annex-B access units and SPS/PPS directly to [RtspServer].
 */
class RtspEncoder(
    private val handler: Handler,
    private val rtsp: RtspServer,
    width: Int,
    height: Int,
    fps: Int,
    private val onError: (String) -> Unit,
) {
    private val codec = MediaCodec.createEncoderByType("video/avc")
    val surface: Surface
    private var closed = false
    private val drain = object : Runnable {
        override fun run() {
            if (closed) return
            try {
                drainFrames()
            } catch (e: Exception) {
                onError(e.message ?: "RTSP encoder failed")
                return
            }
            if (!closed) handler.postDelayed(this, 33)
        }
    }

    init {
        try {
            val format = MediaFormat.createVideoFormat("video/avc", width, height).apply {
                setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
                setInteger(MediaFormat.KEY_BIT_RATE, (width.toLong() * height * fps / 5).coerceIn(250_000, 6_000_000).toInt())
                setInteger(MediaFormat.KEY_FRAME_RATE, fps)
                setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 1)
                setFloat(MediaFormat.KEY_MAX_FPS_TO_ENCODER, fps.toFloat())
            }
            codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            surface = codec.createInputSurface()
            codec.start()
            rtsp.resetCodecConfig()
            handler.post(drain)
        } catch (e: Exception) {
            codec.release()
            throw e
        }
    }

    fun requestKeyFrame() {
        if (closed) return
        runCatching {
            codec.setParameters(Bundle().apply { putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0) })
        }
    }

    private fun drainFrames() {
        val info = MediaCodec.BufferInfo()
        repeat(32) {
            val index = codec.dequeueOutputBuffer(info, 0)
            if (index == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                val fmt = codec.outputFormat
                val sps = fmt.getByteBuffer("csd-0")?.let { buf ->
                    buf.duplicate().let { d -> ByteArray(d.remaining()).also(d::get) }
                }
                val pps = fmt.getByteBuffer("csd-1")?.let { buf ->
                    buf.duplicate().let { d -> ByteArray(d.remaining()).also(d::get) }
                }
                rtsp.onCodecConfig(sps, pps)
                return@repeat
            }
            if (index < 0) return
            try {
                if (info.size > 0) {
                    val buffer = codec.getOutputBuffer(index)!!
                    buffer.position(info.offset)
                    buffer.limit(info.offset + info.size)
                    val bytes = ByteArray(info.size)
                    buffer.get(bytes)
                    if (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0) {
                        rtsp.onCodecConfigBuffer(bytes)
                    } else {
                        val keyFrame = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
                        rtsp.onEncodedFrame(bytes, info.presentationTimeUs, keyFrame)
                    }
                }
            } finally {
                codec.releaseOutputBuffer(index, false)
            }
        }
    }

    fun close() {
        if (closed) return
        closed = true
        handler.removeCallbacks(drain)
        runCatching { codec.stop() }
        codec.release()
        surface.release()
    }
}
