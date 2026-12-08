import Foundation
import System

enum FileError: Error, Equatable {
    /// A read came up short: the file is `now` bytes long, `opened` when it was opened.
    case sizeChanged(opened: Int, now: Int)
    /// A read came up short, and the path names another file now, or none.
    case replaced
    case notRegularFile
}

extension FileError: LocalizedError {
    var errorDescription: String? {
        switch self {
        case let .sizeChanged(opened, now):
            "File changed size while hashing (\(String(opened, pluralizing: "byte")) when opened, \(now) now)"
        case .replaced:
            "File replaced while hashing"
        case .notRegularFile:
            "Not a regular file"
        }
    }
}

/**
 A file opened once for everything a scan reads from it, like the `FileDesc` Security's `Universal`, `MachO` and
 `CodeDirectory::Builder` share: headers and tables are read at their offset, and long ranges are streamed in chunks.

 Nothing is mapped: a mapping faults on a bad block of a damaged disk image, which kills the process, and Foundation
 reads a whole file into memory rather than map it from such a volume. A read fails for that one file instead.
 Reads are uncached (`F_NOCACHE`), so scanning large trees does not pollute the unified buffer cache.

 A file can also be an edit of another, made in memory (`init(editing:pieces:)`), which reads like the file it edits.
 */
final class File {
    /// Streaming chunk size (1 MiB).
    static let chunkSize = 1 << 20

    /// A part of an edited file: bytes in memory, a range of the file it edits, or a run of zeros.
    enum Piece {
        case bytes(Data)
        case range(Range<Int>)
        /// A run of zeros: a hole, like the one UPX leaves when it seeks past the end of its output file. It takes
        /// no memory. A read fills the caller's buffer with zeros.
        case zeros(Int)

        var count: Int {
            switch self {
            case let .bytes(data): data.count
            case let .range(range): range.count
            case let .zeros(count): count
            }
        }

        /**
         The part of `pieces` inside `range`. `range` counts bytes from the start of the first piece. A piece that
         crosses a bound of `range` is cut there. Bytes are not copied: a cut piece shares the memory of the piece
         it comes from.

         ```
         pieces           | bytes, 100 | zeros, 1000 | bytes, 50 |
         range                   60 ..<                1120
         result                  | 40  | zeros, 1000 | 20 |
         ```
         */
        static func slice(_ pieces: [Piece], _ range: Range<Int>) -> [Piece] {
            var sliced: [Piece] = []
            var start = 0
            for piece in pieces {
                let lower = max(range.lowerBound, start)
                let upper = min(range.upperBound, start + piece.count)
                if lower < upper {
                    switch piece {
                    case let .bytes(data):
                        sliced.append(.bytes(data[data.startIndex + lower - start ..< data.startIndex + upper - start]))
                    case let .range(whole):
                        sliced.append(.range(whole.lowerBound + lower - start ..< whole.lowerBound + upper - start))
                    case .zeros:
                        sliced.append(.zeros(upper - lower))
                    }
                }
                start += piece.count
            }
            return sliced
        }

        /**
         `pieces` with `data` written at `offset`, as a write to a file does it. The bytes already there are
         replaced. A write past the end leaves a hole of zeros before `data`, as a seek past the end of a file does.

         ```
         pieces           | bytes, 100   |        | bytes, 100 |
         write            40 bytes at 30          40 bytes at 500
         result           | 30 | 40 | 30 |        | bytes, 100 | zeros, 400 | 40 |
         ```
         */
        static func write(_ data: Data, at offset: Int, over pieces: [Piece]) -> [Piece] {
            let count = pieces.reduce(0) { $0 + $1.count }
            let end = offset + data.count
            var written = self.slice(pieces, 0 ..< min(offset, count))
            if offset > count {
                written.append(.zeros(offset - count))
            }
            written.append(.bytes(data))
            if end < count {
                written += self.slice(pieces, end ..< count)
            }
            return written
        }
    }

    /// The size when the file was opened: every range read from it is checked against this size.
    let size: Int
    /// The path opened, which an edit keeps: what a diagnostic or the log names the file by.
    let path: String
    private let fd: FileDescriptor
    /// The device and inode opened, which the path may no longer name by the time a read comes up short.
    private let identity: Inode
    /// The file an edit reads from, and its bytes in order; nil for a file as it is on disk.
    private let edit: Editing?

    /// A file's identity on its volume: the device, and the inode.
    private struct Inode: Equatable {
        let dev: dev_t
        let ino: ino_t
    }

    /// An edit's source, and the pieces that make the edit, in order.
    private struct Editing {
        let base: File
        let pieces: [Piece]
    }

    /**
     Open the regular file at `path`. The walk found one there, but the path may name something else by the time it is
     opened: it is opened without blocking, so a FIFO put in its place cannot hang the scan in open(2), and anything but
     a regular file is refused before it is read.
     */
    init(path: String) throws {
        let fd = try FileDescriptor.open(FilePath(path), .readOnly, options: .nonBlocking)
        var info = stat()
        guard unsafe fstat(fd.rawValue, &info) == 0 else {
            let error = Errno(rawValue: errno)
            try? fd.close()
            throw error
        }
        guard info.st_mode & S_IFMT == S_IFREG else {
            try? fd.close()
            throw FileError.notRegularFile
        }
        // A regular file: its reads block as usual.
        _ = fcntl(fd.rawValue, F_SETFL, 0)
        _ = fcntl(fd.rawValue, F_NOCACHE, 1)

        self.path = path
        self.fd = fd
        self.size = Int(info.st_size)
        self.identity = Inode(dev: info.st_dev, ino: info.st_ino)
        self.edit = nil
    }

    /**
     The file `pieces` make, in order: an edit of `base`, built in memory like the copy Security's `MachOEditor` makes
     before it writes one, where the bytes it keeps are read from `base` when they are asked for rather than copied.
     */
    init(editing base: File, pieces: [Piece]) {
        self.path = base.path
        self.fd = base.fd
        self.size = pieces.reduce(0) { $0 + $1.count }
        self.identity = base.identity
        self.edit = Editing(base: base, pieces: pieces)
    }

    deinit {
        // An edit reads through the descriptor of the file it edits, which closes it.
        if self.edit == nil {
            try? self.fd.close()
        }
    }

    /**
     The `count` bytes at `offset`, which the caller has checked against `size`. Throws when the file no longer holds them.
     */
    func read(at offset: Int, count: Int) throws -> Data {
        // Anything above a page is mapped from the kernel, like the stream buffer: freed, it goes back at once.
        var data = if count > Int(getpagesize()) {
            try Self.mapped(count)
        } else {
            Data(count: count)
        }
        guard try self.read(at: offset, into: &data, range: 0 ..< count) == count else {
            throw self.shortRead()
        }
        return data
    }

    /**
     Stream `range` through `consume` in chunks, the way Security's `CodeDirectory::Builder` reads the code of one
     architecture from the descriptor at its offset. Throws when the file no longer holds the range.

     A chunk is a view of the one buffer every read fills. It is good until `consume` returns: one kept longer is
     copied when the next read comes.
     */
    func stream(_ range: Range<Int>, _ consume: (Data) throws -> Void) throws {
        // A buffer the range's size up to a chunk, mapped from the kernel past a page as `read` maps one: a gap of a
        // few bytes between tables, which verify reads by the hundred thousand, costs no map.
        let count = min(Self.chunkSize, range.count)
        var chunk = count > Int(getpagesize()) ? try Self.mapped(count) : Data(count: count)
        var offset = range.lowerBound
        while offset < range.upperBound {
            let count = min(Self.chunkSize, range.upperBound - offset)
            guard try self.read(at: offset, into: &chunk, range: 0 ..< count) == count else {
                throw self.shortRead()
            }
            try consume(chunk.prefix(count))
            offset += count
        }
    }

    /**
     How a diagnostic describes an error: an I/O error as `strerror` says it, like a walk error, without the
     "The operation couldn't be completed." that `Errno`'s own `localizedDescription` puts before it; any other error
     by its own description.
     */
    static func message(for error: Error) -> String {
        (error as? Errno)?.description ?? error.localizedDescription
    }

    /// Whether `error` is the file failing to be read, or changing under the read, the file or a slice of a universal
    /// one: the file's failure, not the edit's or the parse's, which the bytes would meet the same way.
    static func isReadError(_ error: Error) -> Bool {
        let error = (error as? SliceError)?.error ?? error
        return error is Errno || error is FileError
    }

    // MARK: - Private

    /**
     `count` zeroed bytes mapped from the kernel rather than taken from malloc, unmapped when the data is released:
     freed, the pages go back at once, where emptied malloc regions stay resident across the hash threads, and a short
     file only touches the pages it fills.
     */
    private static func mapped(_ count: Int) throws -> Data {
        guard
            let base = unsafe mmap(nil, count, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0),
            unsafe base != MAP_FAILED
        else {
            throw Errno(rawValue: errno)
        }
        return unsafe Data(bytesNoCopy: base, count: count, deallocator: .unmap)
    }

    /**
     The error for a read that came up short of the size the file had when it was opened: the path has been replaced
     (it names another file now, or none), or the file itself changed size.
     */
    private func shortRead() -> FileError {
        if let base = self.edit?.base {
            return base.shortRead()
        }
        var now = stat()
        guard unsafe stat(self.path, &now) == 0, Inode(dev: now.st_dev, ino: now.st_ino) == self.identity else {
            return .replaced
        }
        return .sizeChanged(opened: self.size, now: Int(now.st_size))
    }

    /**
     Fill `range` of `data` from `offset`: a single `pread` may return fewer bytes than asked (on a network file system,
     say), so read until the range is full or the file ends. Returns the count read.
     */
    private func read(at offset: Int, into data: inout Data, range: Range<Int>) throws -> Int {
        if let edit = self.edit {
            return try Self.read(edit.pieces, of: edit.base, at: offset, into: &data, range: range)
        }
        // What makes the read below safe: `pread` writes inside the data, whatever range the caller asked for.
        precondition(range.lowerBound >= 0 && range.upperBound <= data.count)
        var filled = 0
        while filled < range.count {
            let count = try unsafe data.withUnsafeMutableBytes { buffer in
                let rest = unsafe UnsafeMutableRawBufferPointer(rebasing: buffer[range.lowerBound + filled ..< range.upperBound])
                return try unsafe self.fd.read(fromAbsoluteOffset: Int64(offset + filled), into: rest)
            }
            if count == 0 {
                break
            }
            filled += count
        }
        return filled
    }

    /**
     Fill `range` of `data` from `offset` in the file `pieces` make, each from memory, from `base` or with zeros, until
     the range is full, the pieces end, or `base` comes up short. Returns the count read.
     */
    private static func read(_ pieces: [Piece], of base: File, at offset: Int, into data: inout Data, range: Range<Int>) throws -> Int {
        var filled = 0
        var start = 0
        for piece in pieces where filled < range.count {
            defer {
                start += piece.count
            }
            let skip = offset + filled - start
            guard skip < piece.count else {
                continue
            }
            let count = min(piece.count - skip, range.count - filled)
            let target = range.lowerBound + filled ..< range.lowerBound + filled + count
            switch piece {
            case let .bytes(bytes):
                data.replaceSubrange(target, with: bytes.bytes(in: skip ..< skip + count))
            case let .range(range):
                let read = try base.read(at: range.lowerBound + skip, into: &data, range: target)
                guard read == count else {
                    return filled + read
                }
            case .zeros:
                data.resetBytes(in: target)
            }
            filled += count
        }
        return filled
    }
}
