"""Voice call over the relay connection.

16 kHz mono int16 PCM: the microphone stream slices audio into 20 ms
frames, each sent as a b'A' payload at priority 1 (behind control,
ahead of video frames). Incoming frames are buffered and consumed by
the speaker stream's callback, padded with silence on underrun.
Requires the `sounddevice` package (PortAudio); raises RuntimeError
with a clear message when audio is unavailable so UIs can degrade
gracefully instead of dying.
"""
import threading

SAMPLE_RATE = 16000
CHANNELS = 1
FRAME_SAMPLES = 320          # 20 ms at 16 kHz
FRAME_BYTES = FRAME_SAMPLES * 2  # int16


class AudioCall:
    def __init__(self, send_pcm):
        """send_pcm(bytes) -> bool: app-supplied transport (Connection.send_audio)."""
        self._send = send_pcm
        self.active = False
        self._in_stream = None
        self._out_stream = None
        self._play_buf = bytearray()
        self._lock = threading.Lock()

    # -- lifecycle -----------------------------------------------------
    def start(self):
        if self.active:
            return
        try:
            import sounddevice as sd
        except ImportError as e:
            raise RuntimeError("voice call needs the 'sounddevice' package") from e
        try:
            self._in_stream = sd.InputStream(
                samplerate=SAMPLE_RATE, channels=CHANNELS,
                dtype="int16", blocksize=FRAME_SAMPLES, callback=self._on_input)
            self._out_stream = sd.OutputStream(
                samplerate=SAMPLE_RATE, channels=CHANNELS,
                dtype="int16", blocksize=FRAME_SAMPLES, callback=self._on_output)
            self._in_stream.start()
            self._out_stream.start()
        except Exception as e:
            self.stop()
            raise RuntimeError(f"no usable microphone/speaker: {e}") from e
        self.active = True

    def stop(self):
        self.active = False
        for stream in (self._in_stream, self._out_stream):
            if stream is not None:
                try:
                    stream.stop(); stream.close()
                except Exception:
                    pass
        self._in_stream = self._out_stream = None
        with self._lock:
            self._play_buf.clear()

    # -- stream callbacks (sounddevice thread) -------------------------
    def _on_input(self, in_data, frames, time_info, status):
        try:
            self._send(bytes(in_data.tobytes()))
        except Exception:
            pass

    def _on_output(self, out_data, frames, time_info, status):
        need = frames * 2  # int16 mono
        with self._lock:
            chunk = bytes(self._play_buf[:need])
            del self._play_buf[:need]
        if len(chunk) < need:
            chunk += b"\x00" * (need - len(chunk))
        import numpy as np
        out_data[:] = np.frombuffer(chunk, dtype=np.int16).reshape(out_data.shape)

    # -- peer audio ------------------------------------------------------
    def handle_audio(self, pcm: bytes):
        if not self.active:
            return
        with self._lock:
            self._play_buf += pcm
            # bound latency/memory: drop oldest beyond ~2 seconds
            if len(self._play_buf) > SAMPLE_RATE * 2 * 2:
                del self._play_buf[:len(self._play_buf) - SAMPLE_RATE * 2 * 2]
