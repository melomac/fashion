import Foundation

extension String {
    /**
     The count followed by `noun`, or by its `plural` unless the count is one: `String(2, pluralizing: "file")` is
     "2 files". The plural defaults to `noun` + "s"; pass it for any other noun: `String(2, pluralizing: "hash", plural: "hashes")`.
     */
    init(_ count: Int, pluralizing noun: String, plural: String? = nil) {
        self = "\(count) \(count == 1 ? noun : plural ?? noun + "s")"
    }

    /// The string after as many of `pad` as bring it to `width` characters: a number set flush right, or zero-filled.
    func leftPadded(to width: Int, with pad: Character = " ") -> String {
        String(repeating: pad, count: max(0, width - self.count)) + self
    }
}

extension Data {
    /**
     The bytes at `range`, counted from the first byte like a Mach-O offset, as a view rather than a copy. A slice of a
     buffer, such as a blob inside a superblob, keeps the buffer's indices, so its offsets never index it directly.
     */
    func bytes(in range: Range<Int>) -> Data {
        self[self.startIndex + range.lowerBound ..< self.startIndex + range.upperBound]
    }

    /**
     The `T` at `offset`, counted from the first byte, in the machine's byte order and at any alignment: what
     `UnsafeRawBufferPointer.loadUnaligned` reads, with the bounds checked in every build. A `T` that reaches past the
     end traps, as a subscript does.

     `T` must be a type every bit pattern is a value of: an integer, or a C structure of integers.
     */
    func loadUnaligned<T: BitwiseCopyable>(fromByteOffset offset: Int = 0, as type: T.Type) -> T {
        unsafe self.bytes.unsafeLoadUnaligned(fromByteOffset: offset, as: type)
    }

    /// Append `value` big-endian, as a code signature and a universal file's table hold their numbers.
    mutating func appendBigEndian<T: FixedWidthInteger>(_ value: T) {
        for shift in stride(from: T.bitWidth - 8, through: 0, by: -8) {
            self.append(UInt8(truncatingIfNeeded: value >> shift))
        }
    }
}

extension Sequence<UInt8> {
    /**
     Lowercase hex encoding via a nibble lookup table.

     Locale-independent and far faster than `String(format:)`,
     which matters when emitting many digests per file across a large tree.
     */
    var hexString: String {
        let digits: [UInt8] = Array("0123456789abcdef".utf8)
        var out: [UInt8] = []
        for byte in self {
            out.append(digits[Int(byte >> 4)])
            out.append(digits[Int(byte & 0x0f)])
        }
        return String(decoding: out, as: UTF8.self)
    }
}

extension BinaryInteger {
    /// The number in hexadecimal, as an offset or a size reads beside an address: `0x7000`.
    var hex: String {
        "0x" + String(self, radix: 16)
    }

    /// The number in hexadecimal over at least `digits` digits, as a byte or a magic reads: `0x0b`.
    func hex(digits: Int) -> String {
        "0x" + String(self, radix: 16).leftPadded(to: digits, with: "0")
    }
}
