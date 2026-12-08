import CMachOCompat
import Darwin
import Foundation
import os
import System

/**
 A pull-based file-tree iterator over one or more root paths, using POSIX fts(3).

 Enumeration is pull-based (`next()`), so the walk stays a short queue ahead of the (slower) hashing stage instead of
 running the whole tree ahead of it. Every root goes to one fts walk, which reports each one that cannot be walked with
 its own error. Sorted, it lists files in the natural order of their paths as it goes, numbers by value: fts orders the
 roots and each directory as it reads it (see `fashion_fts_compare`). Roots nested in one another are walked one after
 the other, not merged.

 Not thread-safe: `next()` must be called serially (the walking thread does exactly this).
 */
@safe
final class FileWalker: Sequence, IteratorProtocol {
    private let reporter: Reporter?
    /// The walk, which only this walker holds: opened by `init`, closed when it ends or by `deinit`, then nil.
    private var fts: UnsafeMutablePointer<FTS>?

    private static let logger = Logger(subsystem: "fashion", category: "walk")

    init(paths: [String], follow: Bool, reporter: Reporter? = nil, sorted: Bool = false) {
        self.reporter = reporter

        // FTS_COMFOLLOW follows a symlink named as a root (`find -H`); under FTS_PHYSICAL inner symlinks are still
        // skipped, and under FTS_LOGICAL it is a no-op.
        let options: Int32 = (follow ? FTS_LOGICAL : FTS_PHYSICAL) | FTS_NOCHDIR | FTS_COMFOLLOW

        var roots = paths.map(Self.root)
        unsafe self.fts = Self.open(roots, options: options, sorted: sorted)
        if unsafe self.fts == nil, errno == ENAMETOOLONG {
            // fts reports a root it cannot look up in order with the others, but refuses all of them when one is
            // longer than its path buffer (about 64 KiB). The roots the kernel could not look up either, PATH_MAX
            // bytes or more, are reported here instead, and the walk is retried with the others.
            for root in roots where root.utf8.count >= PATH_MAX {
                self.report(root, .fileNameTooLong)
            }
            roots.removeAll { $0.utf8.count >= PATH_MAX }
            unsafe self.fts = Self.open(roots, options: options, sorted: sorted)
        }
        if unsafe self.fts == nil {
            let error = Errno(rawValue: errno)
            for root in roots {
                self.report(root, error)
            }
        }
    }

    deinit {
        // Close the fts handle if the walk was abandoned before it drained.
        if let fts = unsafe self.fts {
            unsafe fts_close(fts)
        }
    }

    /**
     The next regular file path, or nil when every root has been fully walked.
     */
    func next() -> String? {
        guard let fts = unsafe self.fts else {
            return nil
        }

        while true {
            // The end of the walk: with FTS_NOCHDIR, fts_read fails only out of memory.
            guard let entry = unsafe fts_read(fts) else {
                unsafe fts_close(fts)
                unsafe self.fts = nil
                return nil
            }

            var path: String {
                unsafe String(cString: entry.pointee.fts_path)
            }
            let isRoot = unsafe entry.pointee.fts_level == FTS_ROOTLEVEL

            switch unsafe Int32(entry.pointee.fts_info) {
            case FTS_F:
                if let file = unsafe String(validatingCString: entry.pointee.fts_path) {
                    return file
                }
                // A name that is not UTF-8 (on NFS, say) would come back with replacement characters, as another path
                // that might name another file: report it rather than hash something else.
                self.report(path, .illegalByteSequence)

            case FTS_SLNONE where isRoot:
                // A root is followed, and fts says nothing of why its target cannot be looked up: stat does, missing,
                // a link to itself, or into a directory the user cannot search.
                var status = stat()
                unsafe self.report(path, stat(path, &status) == 0 ? .noSuchFileOrDirectory : Errno(rawValue: errno))

            case FTS_SL, FTS_SLNONE:
                // FTS_LOGICAL: symlinks are followed, so these only appear for broken targets.
                // FTS_PHYSICAL: we skip symlinks (follow=false).
                break

            case FTS_DC:
                Self.logger.info("Cycle detected, skipping: \(path, privacy: .public)")

            case FTS_DNR, FTS_ERR, FTS_NS:
                unsafe self.report(path, Errno(rawValue: entry.pointee.fts_errno))

            default:
                // FTS_D (pre-order), FTS_DP (post-order), FTS_DOT, and non-regular files, named or found — skip.
                break
            }
        }
    }

    // MARK: - Private

    /**
     Report `error` for `path`, as `strerror` describes it, now: a walk error has no file lines to go out with.
     */
    private func report(_ path: String, _ error: Errno) {
        guard let reporter else {
            return
        }
        reporter.emit(reporter.report(path: path, message: error.description))
    }

    /**
     `fts_open` over `roots`, or nil with `errno` set when it fails. It expects a null-terminated array of C strings,
     which it copies. An empty list opens, but the first `fts_read` on it crashes: it is no walk at all.
     */
    private static func open(_ roots: [String], options: Int32, sorted: Bool) -> UnsafeMutablePointer<FTS>? {
        guard !roots.isEmpty else {
            return nil
        }
        var argv = unsafe roots.map { unsafe strdup($0) } + [nil]
        defer {
            for unsafe path in unsafe argv {
                unsafe free(path)
            }
        }
        return unsafe fts_open(&argv, options, sorted ? fashion_fts_compare : nil)
    }

    /**
     A root as fts walks it. fts builds child paths as the root exactly as given plus "/" plus the entry name: below a
     macOS 26 deployment target libc appends the slash unconditionally, so `dir/` walks as `dir//file`, and newer libc
     collapses one trailing slash but not two. A directory's are trimmed, keeping a bare "/"; anything else keeps
     them, so `file/` is reported as not a directory rather than hashed.
     */
    private static func root(_ path: String) -> String {
        var trimmed = path[...]
        while trimmed.utf8.count > 1, trimmed.last == "/" {
            trimmed.removeLast()
        }

        var info = stat()
        guard
            trimmed.count < path.count,
            unsafe stat(path, &info) == 0,
            info.st_mode & S_IFMT == S_IFDIR
        else {
            return path
        }
        return String(trimmed)
    }
}
