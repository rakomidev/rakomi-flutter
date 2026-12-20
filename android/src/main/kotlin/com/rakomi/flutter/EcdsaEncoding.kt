package com.rakomi.flutter

import java.math.BigInteger

/** P-256 ECDSA encodings: DER signature to JOSE `R‖S`, and 32-byte coordinates. */
internal object EcdsaEncoding {
    private const val SIZE = 32

    /** A big-endian unsigned integer as exactly 32 bytes. */
    fun fixed32(value: BigInteger): ByteArray = unsigned32(value.toByteArray())

    /**
     * `SEQUENCE { INTEGER r, INTEGER s }` (DER, as Java's `SHA256withECDSA`
     * returns it) to the 64-byte `R‖S` a JWS carries. Anything else is refused.
     */
    fun derToRaw(der: ByteArray): ByteArray {
        var i = 0
        fun byte(): Int {
            require(i < der.size) { "truncated ECDSA signature" }
            return der[i++].toInt() and 0xff
        }
        fun length(): Int {
            val first = byte()
            if (first < 0x80) return first
            require(first == 0x81) { "unexpected ECDSA signature length" }
            return byte()
        }
        fun integer(): ByteArray {
            require(byte() == 0x02) { "expected an INTEGER" }
            val len = length()
            require(len in 1..SIZE + 1 && i + len <= der.size) { "bad INTEGER length" }
            return der.copyOfRange(i, i + len).also { i += len }
        }
        require(byte() == 0x30) { "expected a SEQUENCE" }
        require(length() == der.size - i) { "bad SEQUENCE length" }
        val r = integer()
        val s = integer()
        require(i == der.size) { "trailing bytes after the signature" }
        return unsigned32(r) + unsigned32(s)
    }

    private fun unsigned32(bytes: ByteArray): ByteArray {
        var start = 0
        while (start < bytes.size - 1 && bytes[start] == 0.toByte()) start++
        val trimmed = bytes.copyOfRange(start, bytes.size)
        require(trimmed.size <= SIZE) { "integer longer than 32 bytes" }
        return ByteArray(SIZE - trimmed.size) + trimmed
    }
}
