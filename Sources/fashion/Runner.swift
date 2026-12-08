import Foundation
import os
import System

/*
 The scan, end to end. `Hasher.scan()` builds the parts below once per run, then the calling (main) thread walks the
 paths and hands each file to `jobs` hash threads, which print through `Output` and `Console`.

 fashion [hash] [options] <paths>
   |
   v
 Hasher.run() -> scan()         built once per scan:
 Thinner.run() -> scan()          Digester        hash: per-file options, read once
 Unsigner.run() -> scan()         ArtifactWriter  thin: every state of a slice, a file each
 Unpacker.run() -> scan()                         unsign, unpack: the file as the edits leave it
 Verify.run() -> scan()           MachOVerifier   verify: one per image, in the work thread
                                  Console     owns stdout and stderr, and the status line
                                  Reporter    counts, diagnostics, unified log, end of run
                                  SignalTrap  INT/TERM/PIPE: log the end, die of the signal
                                              INFO (^T): progress on stderr
                                  Output      prints each file's lines

 MAIN THREAD: WALKER                HANDOFF           WORK THREADS (x jobs)
 QoS userInitiated                  64 paths          QoS userInitiated
 +--------------------------+       +---------+       +--------------------------------+
 | FileWalker (fts)         |  put  |         |  take | output.started(index, path)    |
 | unsorted: as found       |------>| (index, |------>| open(path), work(file):        |
 | --sort: roots in natural |       |  path)  |       |   hash: digests(file) by mode: |
 | order, each directory    |       |         |       |     symhash | xar-toc |        |
 | by fashion_fts_compare   |       +---------+       |     cdhash | slices | file     |
 | walk errors -> Reporter  |                         |   -> [DigestResult]            |
 +--------------------------+                         |   -> match / quiet -> lines    |
                                                      |   thin, unsign, unpack:        |
                                                      |   ArtifactWriter.lines, the    |
                                                      |   artifacts written -> lines   |
                                                      |   verify: MachOVerifier per    |
                                                      |   image, anomalies -> lines    |
                                                      |   --verify: the same findings  |
                                                      |   to the log alone (hash, thin)|
                                                      |   diagnostics: Reporter, lines |
                                                      | reporter.fileProcessed()       |
                                                      | output.finished(index, lines)  |
                                                      +--------------------------------+
              | handoff.close() when the walk ends                     |
              v                                                        v
        hashing.wait()                                +--------------------------------+
              |                                       | Output (condition)             |
              v                                       |  unsorted: queue now           |
        reporter.end("done")                          |  --sort: hold by index until   |
        exit 0, 1 (no match), 2 (errors)              |  every earlier file queued     |
                                                      |  one thread prints the queue,  |
                                                      |  the others hash on            |
                                                      |  write error -> trap / exit 2  |
                                                      +--------------------------------+
                                                                       |
 status timer (foreground terminal only)                               v
 after 0.5 s, every 100 ms:                           +--------------------------------+
   output.showStatus() ------------------------------>| Console                        |
   "N files · M waiting ·                             |  pipe or file: write as is     |
    hashing …<path>"                                  |  terminal: erase the status    |
                                                      |  line, controls shown as ?,    |
                                                      |  each line in its tint         |
                                                      +--------------------------------+
                                                                       |
                                                                       v
                                                                stdout / stderr

 Signals (command line only):
   SIGINT, SIGTERM  -> reporter.end -> console.close() (never waits) -> die of the signal
   SIGPIPE          -> held back: EPIPE in Console.out -> trap.brokenPipe() -> die of SIGPIPE
   SIGINFO (^T)     -> reporter.progress() -> "fashion: N files with M errors in T, P peak memory"
 */

private let logger = Logger(subsystem: "fashion", category: "runner")

// MARK: Pipeline Types

/**
 One digest of a file: of the whole file, or of one of its slices, named by `label` (`arm64`, `x86_64, ADHOC`),
 or of a file found in place of a slice's artifact, named by its own `path`; by `algorithm`, which tells how it is
 matched and printed.
 */
struct DigestResult {
    let digest: String
    let algorithm: Algorithm
    var label: String?
    var tint = Tint.none
    var path: String?

    /**
     The path as printed: `path (label)`, the bare path for the whole file, or the file's own path for one in place of
     an artifact.
     */
    func display(_ path: String) -> String {
        self.path ?? self.label.map { "\(path) (\($0))" } ?? path
    }
}

/**
 A line to print, and how it shows on a terminal.

 A file's diagnostics are lines of its own, for stderr. Where both streams show on one terminal they print with the
 file's lines rather than as they come (see `Output`), so the terminal shows them together.
 */
struct Line {
    let text: String
    var tint = Tint.none
    var diagnostic = false

    /**
     `lines` under --quiet, for the commands that print paths: the diagnostics stand, and the file is named once,
     `path`, for whatever else was said of it, its artifacts or its findings; nothing for a file nothing was said of.
     Hash mode prints its digests alone instead (`Digester.lines(for:reporter:)`).
     */
    static func quiet(_ lines: [Line], naming path: String) -> [Line] {
        let reports = lines.filter(\.diagnostic)
        return reports + (reports.count < lines.count ? [Line(text: OutputFormatter.formatPath(path))] : [])
    }
}

/**
 How a line shows on a terminal, by what it tells.
 */
enum Tint: Equatable {
    case none
    /// Green: a match by its distance, 0 when identical, as any exact match is, to 1 at the threshold (see `Digester.matchTint(_:)`).
    case match(distance: Double)
    /// Gray: a fuzzy match too distant to mean much, whatever the threshold.
    case weak
    /// Red: a file whose own bytes are malformed, on stderr.
    case malformed
    /// Yellow: any other diagnostic on stderr.
    case error
    /// Dimmed: a synthesized ad-hoc cdhash.
    case adhoc
    /// Red: the embedded cdhash of an invalid signature, on stdout.
    case invalid
    /// Dimmed: the rehashed cdhash of an invalid signature, computed by this tool.
    case rehashed

    /// The SGR parameters that set it: with 256 colors, greens by shade and a gray; with 16, the terminal's own green,
    /// dimmed past identical, and bright black for gray.
    func sgr(colors256: Bool = true) -> String? {
        switch self {
        case .none: nil
        case .malformed, .invalid: "31"
        case .error: "33"
        case .adhoc, .rehashed: "2"
        case let .match(distance):
            // Full green only when identical, then darker greens by quarters of the way to the threshold.
            switch distance {
            case ...0: colors256 ? "38;5;46" : "32" // #00ff00
            case ...0.25: colors256 ? "38;5;40" : "2;32" // #00d700
            case ...0.5: colors256 ? "38;5;34" : "2;32" // #00af00
            case ...0.75: colors256 ? "38;5;28" : "2;32" // #008700
            default: colors256 ? "38;5;22" : "2;32" // #005f00
            }
        case .weak: colors256 ? "38;5;245" : "90"
        }
    }
}

// MARK: - Console

/**
 The terminal side of a run: lines to stdout and stderr. When stdout is a terminal, a status line under the output.
 The status line is erased before any other write and when the run ends, so it never ends up in a pipe, a file or the
 terminal's scrollback.

 On a terminal, control characters in a line show as "?" (see `printable(_:)`), and a line shows in its tint unless
 `TERM=dumb` or `NO_COLOR` is set (https://no-color.org): in 256 colors when `TERM` (xterm-256color, xterm-direct) or
 `COLORTERM` claims them, in 16 otherwise.

 Off a terminal there is no status line, and lines go straight out: the callers' own locks keep them whole, and nothing
 here makes a signal handler or a diagnostic wait for a stdout write blocked by a reader that stopped reading.
 */
final class Console: @unchecked Sendable {
    /// Whether stdout is a terminal that can show the status line (not Emacs-style `TERM=dumb`).
    private static let environment = ProcessInfo.processInfo.environment
    private static let dumb = Console.environment["TERM"] == "dumb"
    let isLive = isatty(STDOUT_FILENO) == 1 && !Console.dumb
    private let stdoutIsTerminal = isatty(STDOUT_FILENO) == 1
    private let stderrIsTerminal = isatty(STDERR_FILENO) == 1
    /// Whether stdout and stderr both show on a terminal, where a file's diagnostics print with its lines (see `Output`).
    let streamsMeet = isatty(STDOUT_FILENO) == 1 && isatty(STDERR_FILENO) == 1
    private let tints = !Console.dumb && Console.environment["NO_COLOR", default: ""].isEmpty
    private let colors256 = ["256color", "direct"].contains { Console.environment["TERM", default: ""].contains($0) } || Console.environment["COLORTERM"] != nil
    private let lock = NSLock()
    private var shown = false
    private var closed = false
    /// The status line as last drawn, drawn again under the lines that take its row.
    private var lastStatus: [UInt8] = []

    /**
     Write lines to stdout, in one write, none for no lines; throws on a write error.
     */
    func out(_ lines: some Sequence<Line>) throws {
        var bytes: [UInt8] = []
        for line in lines {
            bytes.append(contentsOf: self.rendered(line.text, tint: line.tint, terminal: self.stdoutIsTerminal).utf8)
            bytes.append(UInt8(ascii: "\n"))
        }
        guard !bytes.isEmpty else {
            return
        }
        try self.write(bytes, to: .standardOutput)
    }

    /**
     Write a line to stderr. A write error must not abort the scan; a closed stderr pipe still ends it through the
     trapped SIGPIPE.
     */
    func err(_ line: String, tint: Tint = .none) {
        try? self.write((self.rendered(line, tint: tint, terminal: self.stderrIsTerminal) + "\n").utf8, to: .standardError)
    }

    /**
     Show `head` followed by as much of the end of `path` as fits the terminal, until the run is over.
     */
    func status(_ head: String, path: String) {
        // Not from a background job, which would draw over the shell's prompt and what is being typed.
        guard
            self.isLive,
            tcgetpgrp(STDOUT_FILENO) == getpgrp()
        else {
            return
        }
        self.lock.withLock {
            guard !self.closed else {
                return
            }

            var size = winsize()
            let width = unsafe ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col > 0 ? Int(size.ws_col) : 80

            let path = Self.printable(path)
            let room = max(width - 1 - head.count, 1)
            let tail = path.count <= room ? path : "…" + path.suffix(room - 1)

            // Dim, and without auto-wrap so a line too wide for the terminal is clipped: one carriage return erases it.
            self.lastStatus = Array("\r\u{1B}[2m\u{1B}[?7l\(head)\(tail)\u{1B}[?7h\u{1B}[22m\u{1B}[K".utf8)
            self.draw()
        }
    }

    /**
     Caller holds the lock: draw the status line as it was last given.
     */
    private func draw() {
        _ = try? FileDescriptor.standardOutput.writeAll(self.lastStatus)
        self.shown = true
    }

    /**
     Take the status line off the terminal for good: the run is over. Signal handlers call this, so it never waits: whoever
     holds the lock is writing a line, which erased the status line first.
     */
    func close() {
        guard
            self.isLive,
            self.lock.try()
        else {
            return
        }
        defer {
            self.lock.unlock()
        }
        self.erase()
        self.closed = true
    }

    /**
     A line as a terminal may show it: a control character from a file name, such as ESC, would move the cursor,
     restyle the terminal or rewrite earlier output, and a format character, such as the right-to-left override that
     reverses the end of a name or a zero-width space that hides in it, would show the name as another, so each
     shows as "?", as `ls` shows what `iswprint` rejects. Pipes and files get every byte.
     */
    static func printable(_ line: String) -> String {
        guard line.unicodeScalars.contains(where: { !Self.isPrintable($0) }) else {
            return line
        }
        return String(String.UnicodeScalarView(line.unicodeScalars.map { Self.isPrintable($0) ? $0 : "?" }))
    }

    /// Whether a terminal shows `scalar` as itself: not a control (C0, DEL, C1: general category Cc) nor a format
    /// character (Cf), which `ls` in a UTF-8 locale replaces too; spaces, marks and private-use characters it shows.
    static func isPrintable(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.properties.generalCategory {
        case .control, .format: false
        default: true
        }
    }

    /**
     A printable line in its tint, which ends with the line.
     */
    static func tinted(_ line: String, _ tint: Tint, colors256: Bool = true) -> String {
        tint.sgr(colors256: colors256).map { "\u{1B}[\($0)m\(line)\u{1B}[0m" } ?? line
    }

    /**
     A line as a terminal shows it, printable and in its tint; as is anywhere else.
     */
    private func rendered(_ line: String, tint: Tint, terminal: Bool) -> String {
        terminal ? Self.tinted(Self.printable(line), self.tints ? tint : .none, colors256: self.colors256) : line
    }

    /**
     On a terminal, erase the status line first, under the lock so it cannot be redrawn in the middle of the lines, and
     draw it again under them, as it was, rather than leave its row empty until the next tick. A line for stderr erases
     it only where stderr shows on a terminal too: sent to a file or /dev/null, it lands nowhere near the status line.
     */
    private func write(_ bytes: some Sequence<UInt8>, to fd: FileDescriptor) throws {
        guard
            self.isLive,
            fd == .standardOutput || self.stderrIsTerminal
        else {
            _ = try fd.writeAll(bytes)
            return
        }
        try self.lock.withLock {
            let shown = self.shown
            self.erase()
            _ = try fd.writeAll(bytes)
            if shown {
                self.draw()
            }
        }
    }

    /**
     Caller holds the lock.
     */
    private func erase() {
        if self.shown {
            _ = try? FileDescriptor.standardOutput.writeAll("\r\u{1B}[K".utf8)
            self.shown = false
        }
    }
}

// MARK: - Output

/**
 Thread-safe stdout writer: each file's lines print once it is hashed, right away or, with --sort, in the sorted
 order the paths were handed out, holding a file's lines until every file before it has printed. On a terminal, the
 status line shows the count of hashed files, the files held back and the file hashed for the longest.

 Lines ready to print queue up, and the first hash thread to find nobody printing prints them: all that have queued
 up each time a write returns, until none are left. The others hash on rather than wait, each for a write of its own,
 on a terminal that takes lines slower than they are hashed. Hashing then runs ahead of the terminal, by up to
 `backlog` lines before the hash threads wait for it, rather than in step with it.

 Where stdout and stderr both show on a terminal, a file's diagnostics queue with its lines, so the terminal shows
 them together; anywhere else they go out as they come, since nothing shows the two streams side by side and a line
 that waits in the queue is lost should the run end first.
 */
final class Output: @unchecked Sendable {
    /**
     How many lines may queue up for a slow terminal before the hash threads wait for it: a fraction of a second of
     small files, which carries them through a terminal's longer stalls, a few MB at most when full.
     */
    static let backlog = 1 << 13

    private let condition = NSCondition()
    private let sorted: Bool
    private let console: Console
    private let reporter: Reporter
    private let trap: SignalTrap?
    /// What the threads do to a file, for the status line: "hashing", "thinning".
    private let activity: String
    private var held: [Int: [Line]] = [:]
    private var hashing: [Int: String] = [:]
    private var queued: [Line] = []
    private var printing = false
    private var next = 0
    private var printed = false

    init(sorted: Bool, activity: String, console: Console, reporter: Reporter, trap: SignalTrap?) {
        self.sorted = sorted
        self.activity = activity
        self.console = console
        self.reporter = reporter
        self.trap = trap
    }

    /**
     Whether any line was printed on stdout, which in match mode means a file matched; diagnostics do not count.
     */
    var printedAny: Bool {
        self.condition.withLock { self.printed }
    }

    /**
     Note the file handed out at `index` as being hashed, for the status line.
     */
    func started(_ index: Int, path: String) {
        // Off a terminal nothing reads it: don't make every hash thread wait for the lock.
        guard self.console.isLive else {
            return
        }
        self.condition.withLock {
            self.hashing[index] = path
        }
    }

    /**
     Queue the lines of the file handed out at `index`, and print the queue unless another thread is printing it.
     */
    func finished(_ index: Int, lines: [Line]) {
        var lines = lines
        if !self.console.streamsMeet {
            for line in lines where line.diagnostic {
                self.reporter.emit(line)
            }
            lines.removeAll(where: \.diagnostic)
        }

        self.condition.lock()
        defer {
            self.condition.unlock()
        }
        self.hashing[index] = nil

        // Unsorted, a finished file is simply the next to print.
        self.held[self.sorted ? index : self.next] = lines
        while let ready = self.held.removeValue(forKey: self.next) {
            self.queued += ready
            self.next += 1
            if ready.contains(where: { !$0.diagnostic }) {
                self.printed = true
            }
        }

        // Another thread is printing: leave the lines to it, and wait only once it is far behind.
        while self.printing, self.queued.count > Self.backlog {
            self.condition.wait()
        }
        guard !self.printing else {
            return
        }
        self.printing = true
        while !self.queued.isEmpty {
            let lines = self.queued
            self.queued = []
            // Room for the threads waiting on the backlog; the write itself waits for nobody but the reader.
            self.condition.broadcast()
            self.condition.unlock()
            self.write(lines)
            self.condition.lock()
        }
        self.printing = false
    }

    /// What the status line shows of the work in flight: the file hashed for the longest, and the files held back.
    private struct Status {
        let path: String
        let waiting: Int
    }

    /**
     Redraw the status line: the count of hashed files, the lines held back and the file hashed for the longest.
     */
    func showStatus() {
        let status: Status? = self.condition.withLock {
            guard let path = self.hashing.min(by: { $0.key < $1.key })?.value else {
                return nil
            }
            return Status(path: path, waiting: self.held.count)
        }
        guard let status else {
            return
        }
        // Off the lock: the write waits for the terminal, and the hash threads must not wait for that.
        self.console.status("\(String(self.reporter.fileCount, pluralizing: "file")) · \(status.waiting > 0 ? "\(status.waiting) waiting · " : "")\(self.activity) ", path: status.path)
    }

    /**
     One thread prints at a time, so lines from concurrent hash threads never interleave.

     A file's diagnostics go to stderr as they come among its lines, where the terminal shows them together.
     */
    private func write(_ lines: [Line]) {
        var start = lines.startIndex
        for index in lines.indices where lines[index].diagnostic {
            self.write(lines[start ..< index])
            self.reporter.emit(lines[index])
            start = index + 1
        }
        self.write(lines[start...])
    }

    private func write(_ lines: ArraySlice<Line>) {
        do {
            try self.console.out(lines)
        } catch {
            if error as? Errno == .brokenPipe {
                // The reader went away (`| head`): if the trap holds SIGPIPE, this logs the end and dies of it
                // silently, as the process would have without the trap.
                self.trap?.brokenPipe()
            }

            // Otherwise nothing more can be delivered (SIGPIPE inherited as ignored, or stdout closed): report
            // and exit like coreutils, rather than crash on the uncaught error.
            let description = OutputFormatter.formatDiagnostic(File.message(for: error))
            self.reporter.end("Stopped by write error: \(description)")
            self.console.err("fashion: write error: \(description)", tint: .error)
            ArtifactWriter.abandonInProgress()

            exit(2)
        }
    }
}

// MARK: - Reporter

/// An error a file's own bytes are at fault for: Mach-O, signature, XAR or UPX data that does not parse, or that
/// goes past a limit only a crafted file reaches. Reported red, where any other failure is yellow (`Reporter.tint`).
protocol MalformedInput: Error {}

/**
 Thread-safe bookkeeping for one run, callable from the walking and hash threads as well as signal handlers:
 - diagnostics go to both stderr (for the user and scripts) and the unified log (for a persistent, queryable record),
   and failures are counted so the process can exit non-zero when any path could not be enumerated or hashed; a
   file's are logged and counted as they come, and printed with its lines where a terminal shows them together;
 - files are counted as hash threads finish them, for the status line, the progress report on SIGINFO and the end of
   the run, which is logged exactly once whether the run completes or is interrupted;
 - the progress report and the end of the run carry the peak memory footprint, which the kernel tracks on its own.
 */
final class Reporter: @unchecked Sendable {
    /// The counts, which ending the run on a signal reads.
    private let lock = NSLock()
    /// Keeps stderr lines whole; never held with `lock`, so a stderr write blocked by a reader that stopped reading
    /// cannot keep a signal from ending the run.
    private let lineLock = NSLock()
    private let console: Console
    private let clock = ContinuousClock()
    private let start: ContinuousClock.Instant
    private var files = 0
    private var errors = 0
    private var ended = false

    init(console: Console = Console()) {
        self.console = console
        self.start = self.clock.now
    }

    var fileCount: Int {
        self.lock.withLock { self.files }
    }

    var errorCount: Int {
        self.lock.withLock { self.errors }
    }

    /// The run's counts as it ended: the files worked on, and the failures among them and the walk.
    private struct Counts {
        let files: Int
        let errors: Int
    }

    /**
     A path that could not be enumerated or hashed, logged and counted now.

     The line is printed with the file's lines, or on its own (see `emit(_:)`).
     */
    func report(path: String, message: String, tint: Tint = .error) -> Line {
        logger.error("\(path, privacy: .public): \(message, privacy: .public)")

        self.lock.withLock {
            self.errors += 1
        }
        return Self.line(path: path, message: message, tint: tint)
    }

    /**
     A path that could not be worked on, for `error`: after the architecture of the slice at fault, in a universal
     file (`subject(_:of:)`), with the message as `File.message(for:)` has it, red for a file whose own bytes are
     malformed and yellow for any other failure (`tint(for:)`).
     */
    func report(path: String, error: Error) -> Line {
        self.report(path: Self.subject(path, of: error), message: File.message(for: error), tint: Self.tint(for: error))
    }

    /// What a diagnostic about `error` names: the file, or the architecture of the slice at fault in a universal one.
    static func subject(_ path: String, of error: Error) -> String {
        self.subject(path, arch: (error as? SliceError)?.arch)
    }

    /// What a diagnostic names: the file, or the architecture of the slice it is about in a universal one, `arch`.
    static func subject(_ path: String, arch: String?) -> String {
        arch.map { "\(path) (\($0))" } ?? path
    }

    /**
     Red for a file whose own bytes are malformed: its Mach-O, signature or XAR does not parse, or goes past a limit only
     a crafted file reaches. Yellow for any other failure: the file could not be read, or changed while it was hashed.
     */
    static func tint(for error: Error) -> Tint {
        ((error as? SliceError)?.error ?? error) is MalformedInput ? .malformed : .error
    }

    /**
     A file that was hashed but deserves a second look, like a failure but uncounted: it leaves the exit status alone.
     */
    func warn(path: String, message: String) -> Line {
        logger.notice("\(path, privacy: .public): \(message, privacy: .public)")

        return Self.line(path: path, message: message, tint: .error)
    }

    /**
     What an algorithm left out of a file's digest, or why it made none: the input TLSH defines no digest of, or what
     lies past its length limit.

     Not a failure but the algorithm's definition: uncounted, though yellow like any other diagnostic.
     */
    func inform(path: String, message: String) -> Line {
        logger.info("\(path, privacy: .public): \(message, privacy: .public)")

        return Self.line(path: path, message: message, tint: .error)
    }

    /**
     Write a diagnostic line now: a walk error, which has no file lines to go out with, or a file's where no terminal
     shows both streams; otherwise the thread printing the file's lines emits its diagnostics among them (see `Output`).
     */
    func emit(_ line: Line) {
        self.lineLock.withLock {
            self.console.err(line.text, tint: line.tint)
        }
    }

    private static func line(path: String, message: String, tint: Tint) -> Line {
        Line(text: "fashion: \(OutputFormatter.formatPath(path)): \(OutputFormatter.formatDiagnostic(message))", tint: tint, diagnostic: true)
    }

    func fileProcessed() {
        self.lock.withLock { self.files += 1 }
    }

    /**
     Report the counts, elapsed time and peak memory so far to the log and to stderr, like `dd` on `SIGINFO` (⌃T).
     */
    func progress() {
        let summary = self.summary(self.lock.withLock { Counts(files: self.files, errors: self.errors) })
        logger.info("Progress: \(summary, privacy: .public)")

        self.lineLock.withLock {
            self.console.err("fashion: \(summary)")
        }
    }

    /**
     Take the status line off the terminal and log the counts, elapsed time and peak memory; calls after the first are
     ignored.
     */
    func end(_ reason: String) {
        self.console.close()
        let counts: Counts? = self.lock.withLock {
            guard !self.ended else {
                return nil
            }
            self.ended = true
            return Counts(files: self.files, errors: self.errors)
        }
        guard let counts else {
            return
        }
        logger.info("\(reason, privacy: .public): \(self.summary(counts), privacy: .public)")
    }

    /**
     Call without holding the lock: the first format loads ICU, which would stall every hash thread's `fileProcessed()`.
     */
    private func summary(_ counts: Counts) -> String {
        let duration = (self.clock.now - self.start).formatted(.units(allowed: [.hours, .minutes, .seconds, .milliseconds], width: .narrow))
        // Not `.byteCount(style:)`: its formatter adds about 1 ms to every run, and its decimal separator follows the locale.
        let peak = Self.peakFootprint().map { bytes in
            let tenths = (bytes + 50000) / 100_000
            return ", \(tenths / 10).\(tenths % 10) MB peak memory"
        } ?? ""

        return "\(String(counts.files, pluralizing: "file")) with \(String(counts.errors, pluralizing: "error")) in \(duration)\(peak)"
    }

    /**
     The highest physical footprint of the process so far, the "peak memory footprint" of `/usr/bin/time -l`. The kernel
     keeps this high-water mark, so a spike between two reports counts even after its memory is freed.
     */
    static func peakFootprint() -> Int64? {
        // The kernel fills a `rusage_info_v4` through an untyped pointer: it is read back from the bytes it filled.
        var info = Data(count: MemoryLayout<rusage_info_v4>.size)
        let status = unsafe info.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) -> Int32 in
            unsafe proc_pid_rusage(getpid(), RUSAGE_INFO_V4, buffer.baseAddress?.assumingMemoryBound(to: rusage_info_t?.self))
        }
        return status == 0 ? Int64(info.loadUnaligned(as: rusage_info_v4.self).ri_lifetime_max_phys_footprint) : nil
    }
}

extension Reporter {
    /**
     One file the scan works on, and what is said about it as the work goes, in the order it comes: each line logged
     and, for a failure, counted at once, as the reporter has it, and kept for the file's own lines to follow.

     ```
     warn("…", arch:)        yellow, a notice in the log, uncounted: the file deserves a second look
     warn(error, fate:)      the same, the error's message and what becomes of the file, after the slice at fault
     warn("…", at: path)     the same, about another path, a file in place of an artifact
     inform("…", arch:)      yellow, info in the log, uncounted: what an algorithm left out, by its definition
     refuse(error, arch:)    red for malformed bytes, yellow otherwise, an error in the log, counted: not worked on
     show(line)              a line for standard output, in its place among the diagnostics
     ```

     `arch` names the architecture of the slice a line is about, in a universal file.
     */
    final class Subject {
        /// The file's path, which every line names.
        let path: String
        private let reporter: Reporter
        /// What was said, in order.
        private(set) var lines: [Line] = []

        init(_ path: String, reporter: Reporter) {
            self.path = path
            self.reporter = reporter
        }

        /// A warning about the file, or its slice `arch`: yellow, a notice in the log, uncounted.
        func warn(_ message: String, arch: String? = nil) {
            self.lines.append(self.reporter.warn(path: Reporter.subject(self.path, arch: arch), message: message))
        }

        /**
         `error`, as `File.message(for:)` has it, and what becomes of the file for it, `fate`, "hashed as it is":
         after the architecture of the slice at fault in a universal file, where it is the file as a whole that meets
         the fate, "the file hashed as it is".
         */
        func warn(_ error: Error, fate: String) {
            let arch = (error as? SliceError)?.arch
            self.warn("\(File.message(for: error)), \(arch == nil ? "" : "the file ")\(fate)", arch: arch)
        }

        /// A warning about another path, a file in place of one of the file's artifacts.
        func warn(_ message: String, at path: String) {
            self.lines.append(self.reporter.warn(path: path, message: message))
        }

        /// What an algorithm left out of the file, or its slice `arch`, by its definition: yellow, info in the log,
        /// uncounted.
        func inform(_ message: String, arch: String? = nil) {
            self.lines.append(self.reporter.inform(path: Reporter.subject(self.path, arch: arch), message: message))
        }

        /// A failure of the file, or of its slice `arch`: an error in the log, counted, red for malformed bytes.
        func refuse(_ error: Error, arch: String? = nil) {
            self.lines.append(self.reporter.report(path: Reporter.subject(self.path, arch: arch), error: error))
        }

        /// A line for standard output, in its place among what was said.
        func show(_ line: Line) {
            self.lines.append(line)
        }
    }

    /// What is said about the file at `path`, as the work on it goes.
    func subject(_ path: String) -> Subject {
        Subject(path, reporter: self)
    }
}

// MARK: - SignalTrap

/**
 Signal handling for the duration of a run:
 - `SIGINT` / `SIGTERM` log the end of the run, then the process dies of that signal so the parent sees the usual status;
 - `SIGINFO` reports progress on ⌃T;
 - `SIGPIPE` is held back so a write to a closed pipe fails with `EPIPE` instead of killing the process mid-write;
   the end of the run is then logged before dying of it, by the stdout writer or, for a closed stderr, when the
   signal reaches its source.

 A signal inherited as ignored (a background job in a script, `nohup`) stays ignored, and `restore()` puts back
 the inherited dispositions once the run is over. Dispositions are process-wide, so only the command line installs
 a trap (see `Hasher.scan(trapSignals:)`).
 */
final class SignalTrap: @unchecked Sendable {
    private let reporter: Reporter
    private let lock = NSLock()
    private var active = true
    private var sources: [DispatchSourceSignal] = []
    private var inherited: [Inherited] = []

    /// A signal's disposition as the run found it, to put back once the run is over.
    private struct Inherited {
        let signo: Int32
        var action: sigaction
    }

    private var holdsBrokenPipe = false

    init(reporter: Reporter) {
        self.reporter = reporter
        self.watch(SIGINT) { $0.stop("Interrupted", dyingOf: SIGINT) }
        self.watch(SIGTERM) { $0.stop("Terminated", dyingOf: SIGTERM) }
        self.watch(SIGINFO) { $0.reporter.progress() }
        self.holdsBrokenPipe = self.watch(SIGPIPE) { $0.stop("Broken pipe", dyingOf: SIGPIPE) }
    }

    /**
     Die of the `SIGPIPE` held back by the trap, as the process would have without it.
     Returns when `SIGPIPE` was inherited as ignored, or once the run is over.
     */
    func brokenPipe() {
        if self.holdsBrokenPipe {
            self.stop("Broken pipe", dyingOf: SIGPIPE)
        }
    }

    func restore() {
        self.lock.withLock {
            // A signal handled from now on came in as the run finished: let the run complete rather than die after "done".
            self.active = false
            for var entry in self.inherited {
                unsafe sigaction(entry.signo, &entry.action, nil)
            }
        }
        for source in self.sources {
            source.cancel()
        }
    }

    /**
     Watch `signo` unless it was inherited as ignored; returns whether it is watched.
     */
    @discardableResult
    private func watch(_ signo: Int32, handler: @escaping @Sendable (SignalTrap) -> Void) -> Bool {
        var action = sigaction()
        unsafe sigaction(signo, nil, &action)

        // Compare as addresses: C function pointers are not Equatable.
        if unsafe unsafeBitCast(action.__sigaction_u.__sa_handler, to: Int.self) == unsafeBitCast(SIG_IGN, to: Int.self) {
            return false
        }

        let source = DispatchSource.makeSignalSource(signal: signo, queue: .global())
        source.setEventHandler { [weak self] in
            if let self {
                handler(self)
            }
        }

        // Ignore the signal only once the source is registered, which happens asynchronously: until then it keeps its
        // default action rather than being lost. Not once the run is over, when restore() has already put it back.
        source.setRegistrationHandler { [weak self] in
            guard let self else {
                return
            }
            self.lock.withLock {
                if self.active {
                    signal(signo, SIG_IGN)
                }
            }
        }

        self.inherited.append(Inherited(signo: signo, action: action))
        self.sources.append(source)
        source.resume()

        return true
    }

    /**
     Log the end of the run and die of `signo`, unless the run is already over.
     */
    private func stop(_ reason: String, dyingOf signo: Int32) {
        // The lock is held until the process dies, so restore() cannot interleave.
        self.lock.withLock {
            guard self.active else {
                return
            }
            self.reporter.end(reason)
            ArtifactWriter.abandonInProgress()

            signal(signo, SIG_DFL)
            raise(signo)
        }
    }
}

// MARK: - Handoff

/**
 Hands the walked paths to the hash threads through a short queue: the walker waits for room before adding a path,
 so it stays at most `capacity` paths ahead of hashing, and a hash thread waits for a path, or for the walk to end.

 One condition variable serves both waits: hash threads wait while the queue is empty, the walker while it is full,
 never both at once. Not semaphores: a semaphore has no owner, and Xcode's Thread Performance Checker reports hash
 threads waiting on one as waiting on "a thread without a QoS class", which nobody is; it leaves a condition alone.
 */
final class Handoff: @unchecked Sendable {
    private let condition = NSCondition()
    private let capacity: Int
    private var queue: [Item] = []

    /// A path as the walk found it, with its place in the walk, for --sort to print the files in that order.
    struct Item {
        let index: Int
        let path: String
    }

    private var closed = false

    init(capacity: Int) {
        self.capacity = capacity
    }

    /**
     Wait for room, then queue the path and wake a hash thread.
     */
    func put(index: Int, path: String) {
        self.condition.lock()
        defer {
            self.condition.unlock()
        }
        while self.queue.count == self.capacity {
            self.condition.wait()
        }
        self.queue.append(Item(index: index, path: path))
        self.condition.signal()
    }

    /**
     Wait for the next path; nil once the walk is over and the queue is empty.
     */
    func take() -> Item? {
        self.condition.lock()
        defer {
            self.condition.unlock()
        }
        while self.queue.isEmpty, !self.closed {
            self.condition.wait()
        }
        guard !self.queue.isEmpty else {
            return nil
        }
        let wasFull = self.queue.count == self.capacity
        let item = self.queue.removeFirst()
        if wasFull {
            // The walker waits for this room, and so may hash threads a signal has not reached yet: wake them all.
            self.condition.broadcast()
        }
        return item
    }

    /**
     End the walk: every hash thread wakes, empties the queue and stops.
     */
    func close() {
        self.condition.lock()
        self.closed = true
        self.condition.broadcast()
        self.condition.unlock()
    }
}

// MARK: - Scan

/**
 The scan: this thread walks the paths and hands each file to `jobs` work threads, which print through `Output`.
 With --sort, the walk sorts each directory as it reads it, so files are handed out in order as they are found.
 */
extension ScanOptions {
    /**
     Walk the paths and hand each file to `jobs` threads, which open it and print the lines `work` returns for it
     (`open(_:reporter:work:)`); `activity` says what they do to a file, for the status line. Returns whether any
     line was printed, and how many paths could not be walked, opened or worked on.

     `trapSignals` logs the end of the run on `SIGINT`, `SIGTERM` and `SIGPIPE`, and progress on `SIGINFO`.
     Signal dispositions are process-wide, so only the command line sets it.
     */
    func run(trapSignals: Bool, activity: String, work: @escaping @Sendable (_ file: File, _ reporter: Reporter) -> [Line]) -> Outcome {
        let console = Console()
        let reporter = Reporter(console: console)
        let trap = trapSignals ? SignalTrap(reporter: reporter) : nil
        let output = Output(sorted: self.sort, activity: activity, console: console, reporter: reporter, trap: trap)

        // The walking thread runs at the work threads' QoS, so it keeps up with them when every core is busy.
        _ = pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0)

        // A few dozen paths of lookahead keep every work thread busy while the walker reads a large directory.
        let handoff = Handoff(capacity: 64)
        let working = DispatchGroup()
        for _ in 0 ..< self.resolvedJobs {
            working.enter()
            let thread = Thread {
                while let item = handoff.take() {
                    output.started(item.index, path: item.path)
                    let lines = Self.open(item.path, reporter: reporter) { work($0, reporter) }
                    reporter.fileProcessed()
                    output.finished(item.index, lines: lines)
                }
                working.leave()
            }
            thread.qualityOfService = .userInitiated
            thread.start()
        }

        // On a terminal, a scan running for more than half a second shows its status line, redrawn ten times a second.
        let ticks = DispatchQueue(label: "status")
        let ticker = console.isLive ? DispatchSource.makeTimerSource(queue: ticks) : nil
        ticker?.setEventHandler { output.showStatus() }
        ticker?.schedule(deadline: .now() + .milliseconds(500), repeating: .milliseconds(100))
        ticker?.resume()

        let files = FileWalker(paths: self.paths, follow: self.follow, reporter: reporter, sorted: self.sort)
        for (index, path) in files.enumerated() {
            handoff.put(index: index, path: path)
        }
        handoff.close()
        working.wait()

        // Let a redraw in flight finish, so the end of the run erases the status line for good.
        ticker?.cancel()
        ticks.sync {}

        reporter.end("Done")
        trap?.restore()

        return Outcome(printedAny: output.printedAny, errorCount: reporter.errorCount)
    }

    /// How a scan ended: whether any line was printed, and how many paths could not be walked, opened or worked on.
    struct Outcome {
        let printedAny: Bool
        let errorCount: Int
    }

    /**
     Open the file at `path` for `work`, and return the lines it makes of it, or the report of a path that cannot be
     opened, which `work` does not see. The file is opened once, here, for everything the command reads from it and
     whatever else it does with the file after its lines, `hash --verify` verifying it: one descriptor, as Security's
     `MachORep` holds one `FileDesc` for everything read of the code it represents, where opening the path again would
     read whatever it names by then. It is closed once the lines are made.
     */
    static func open(_ path: String, reporter: Reporter, work: (File) -> [Line]) -> [Line] {
        let file: File
        do {
            file = try File(path: path)
        } catch {
            return [reporter.report(path: path, message: File.message(for: error))]
        }
        return work(file)
    }
}

// MARK: - Digester

/**
 The work on one file: its digests in the selected mode and the lines to print for them. Built once per scan from the
 command line, so hash threads read plain values instead of resolving every option for every file.
 */
struct Digester {
    /**
     What a scan digests in each file. Every mode but cdhash streams bytes through a `ByteHash`.
     */
    enum Mode {
        /// The file as it is, then whole as the edits left it.
        case file([ByteHash])
        /// The file as it is, then whole as the edits left it, then every state of each slice, as thinr lists them.
        case slices([ByteHash])
        /// The external symbol names of each Mach-O slice, in every state.
        case symhash([ByteHash], separator: String, sortSymbols: Bool)
        /// The table of contents of a XAR archive.
        case xarToc([ByteHash], decompress: Bool)
        /// The code directory hashes of each Mach-O slice.
        case cdhash
    }

    /// The algorithms every file is hashed with: one, or with --match and no --algo, one per shape among the targets.
    let algorithms: [Algorithm]
    let mode: Mode
    let targets: Targets
    let score: Int
    /// Whether match mode prints the files that match no target instead.
    let negate: Bool
    let quiet: Bool
    let exact: Bool
    /// Whether a Mach-O is hashed without its code signatures, and what UPX packed unpacked, as `MachOEditor` edits it;
    /// a file whose packed data does not hold is hashed packed, with a warning, since --unpack hashes every file.
    let unsign: Bool
    let unpack: Bool
    /// Whether TLSH digests are compared without the file length they record.
    let xlen: Bool

    init(_ command: Hasher) {
        self.targets = Targets(command.matchOptions.match, algorithm: command.hash.algo)
        // The algorithms the targets name or, without any, --algo's or the mode's default.
        self.algorithms = self.targets.algorithms.isEmpty ? [command.resolvedAlgorithm] : self.targets.algorithms
        self.score = command.resolvedScore
        self.negate = command.matchOptions.negate
        self.quiet = command.scan.quiet
        self.exact = command.hash.exact
        self.unsign = command.hash.unsign
        self.unpack = command.hash.unpack
        self.xlen = command.matchOptions.xlen

        // --algo cdhash is a mode of its own: validate() refuses it with --symhash, --xar-toc or --slices.
        let hashes = self.algorithms.compactMap(ByteHash.init)
        guard !hashes.isEmpty else {
            self.mode = .cdhash
            return
        }
        self.mode = if command.symbolOptions.symhash {
            .symhash(hashes, separator: command.resolvedSeparator, sortSymbols: command.symbolOptions.order ?? true)
        } else if command.xarOptions.xarToc {
            .xarToc(hashes, decompress: command.xarOptions.decompress)
        } else if command.hash.slices {
            .slices(hashes)
        } else {
            .file(hashes)
        }
    }

    // MARK: - Output Lines

    /**
     The lines to print for one file: every digest or, in match mode, every matching one, each as plain hash mode
     prints it, the slice or state labeled. A quiet match names the file once. A match is green, a fuzzy one by its
     distance.

     Negated, match mode prints a file no digest of which matched as plain hash mode prints it, the path alone when
     quiet, and nothing for one that matched. A file with no digest prints nothing either, quiet or not, as plain
     hash mode prints nothing for it. Such a file is not of the kind the mode hashes: no Mach-O under --symhash or
     cdhash, or a file TLSH defines no digest of. Listing it as matching none would list every such file.

     The file's diagnostics come first: a file that cannot be read is reported in red and prints nothing else;
     what the edits refuse is a warning, and the file prints as it is.
     */
    func lines(for file: File, reporter: Reporter) -> [Line] {
        let subject = reporter.subject(file.path)
        let results: [DigestResult]
        do {
            results = try self.digests(file, subject: subject)
        } catch {
            subject.refuse(error)
            return subject.lines
        }

        let path = file.path
        var lines: [Line] = []
        if self.targets.isEmpty {
            lines = results.map { result in
                Line(text: self.quiet ? result.digest : OutputFormatter.formatLine(digest: result.digest, path: result.display(path), algorithm: result.algorithm), tint: result.tint)
            }
        } else if self.negate {
            let matched = results.contains { self.targets.match($0.digest, algorithm: $0.algorithm, threshold: self.score, xlen: self.xlen) != nil }
            // A file with no digest is not one that matched none: it has nothing to compare, and prints nothing.
            if !matched, !results.isEmpty {
                lines = self.quiet ? [Line(text: OutputFormatter.formatPath(path))] : results.map { result in
                    Line(text: OutputFormatter.formatLine(digest: result.digest, path: result.display(path), algorithm: result.algorithm), tint: result.tint)
                }
            }
        } else {
            for result in results {
                guard let match = self.targets.match(result.digest, algorithm: result.algorithm, threshold: self.score, xlen: self.xlen) else {
                    continue
                }
                let tint = self.matchTint(match.score, algorithm: result.algorithm)
                if self.quiet {
                    lines = [Line(text: OutputFormatter.formatPath(path), tint: tint)]
                    break
                }
                lines.append(Line(text: OutputFormatter.formatLine(digest: result.digest, score: match.score, path: result.display(path), algorithm: result.algorithm), tint: tint))
            }
        }
        return subject.lines + lines
    }

    /**
     A match's green: full for an exact one, whose score is nil, or a fuzzy one by its distance from identical toward
     the --score threshold: an ssdeep similarity falls from 100, a TLSH distance rises from 0, which `algorithm` tells.

     A TLSH distance has no upper bound, so from 300, where the TLSH paper's false positives pass 79% (Table II), a
     match is gray whatever the threshold, and the greens stop there. Those rates count the length, so with --xlen the
     greens run to the threshold.

     An ssdeep match is never gray: the same paper keeps its false positives under 0.1% at any score (Table I).
     */
    func matchTint(_ score: Int?, algorithm: Algorithm) -> Tint {
        guard let score else {
            return .match(distance: 0)
        }
        if algorithm == .ssdeep {
            return .match(distance: Double(100 - score) / Double(max(100 - self.score, 1)))
        }
        if self.xlen {
            return .match(distance: Double(score) / Double(max(self.score, 1)))
        }
        guard score < 300 else {
            return .weak
        }
        return .match(distance: Double(score) / Double(max(min(self.score, 300), 1)))
    }

    /// Whether `error` is UPX data that does not hold, in the file or in a slice of a universal one.
    private static func isUnpackError(_ error: Error) -> Bool {
        error is UnpackError || (error as? SliceError)?.error is UnpackError
    }

    // MARK: - Digests

    /**
     The digests of one file, `read` as the scan opened it, in the selected mode. What is said of the file as it
     goes, the editor's word on an image, a refusal hashed as it is, what a hasher leaves out, goes to `subject`; a
     failure of the file itself, which cannot be read or changed under the read, is thrown.
     */
    private func digests(_ read: File, subject: Reporter.Subject) throws -> [DigestResult] {
        // The edits, with --exact alone the cut and the padding, kept whole for every state to be digested; the file
        // is what every mode then reads, and `source` what the states are pieces of. Hash mode hashes every file: an
        // edit the editor refuses, a Mach-O it cannot parse or a signature it cannot take out, is said once, in a
        // warning after the slice at fault, and the file is hashed as it is, with no state and no second parse; the
        // run exits as if nothing was refused. thinr, unsign and unpack refuse such a file in red, having nothing to
        // write.
        var refused = false
        // Whether what was refused is a slice of a universal file, which keeps its slices as the table places them,
        // where a thin file refused parses no better a second time and is not opened again.
        var refusedSlice = false
        // What the editor refused in cdhash mode, held until the cdhashes are read.
        var unedited: Error?
        // What becomes of a file that is refused, in the mode's words.
        let fate = switch self.mode {
        case .symhash: "no symhash as it is"
        default: "hashed as it is"
        }

        /// The edit the flags ask for, `unsign` and `unpack` as given, the cut as --exact has it: nil for a file the
        /// editor refuses, said with its fate, and for packed data that does not hold under --unpack alone, said as
        /// hashed packed, with --unsign or --exact the edit made again without the unpacking. A file that cannot be
        /// read throws.
        func edit(unsign: Bool, unpack: Bool) throws -> MachOEditor.Edit? {
            do {
                return try MachOEditor.edit(read, exact: self.exact ? .always : .asNeeded, unsign: unsign, unpack: unpack, caveat: { subject.warn($1, arch: $0) })
            } catch where unpack && Self.isUnpackError(error) {
                // Packed data that does not hold, or an image unpacked from it that does not, in the file or a slice
                // of a universal one: the file is hashed packed, every slice of it, the ones that unpacked included;
                // with --unsign, its signatures out. unpack writes what decompressed under --keep.
                subject.warn(error, fate: "hashed packed")
                return self.unsign || self.exact ? try edit(unsign: self.unsign, unpack: false) : nil
            } catch where File.isReadError(error) {
                // The file could not be read, or changed under the read: the file's failure, reported once, where the
                // bytes would fail the same way.
                throw error
            } catch {
                refused = true
                refusedSlice = error is SliceError
                // cdhash mode reads the image itself next and reports what it finds there. The editor's refusal
                // is held until then, and reported only if cdhash mode does not report the same fault.
                if case .cdhash = self.mode {
                    unedited = error
                } else {
                    // A universal file whose slice is refused is hashed as it is, its other slices' symbols read,
                    // where a thin file has no symhash.
                    subject.warn(error, fate: refusedSlice ? "hashed as it is" : fate)
                }
                return nil
            }
        }
        let edited = try self.unsign || self.unpack || self.exact ? edit(unsign: self.unsign, unpack: self.unpack) : nil
        let file = edited?.file ?? read

        // The exact cut alone, which is no edit, for the file as it is: where the editor read the file and changed
        // nothing of it, or did not read it. A file it changed was cut as it went, and is not cut a second time, which
        // the lenient end rule would refuse on an image cut back to its segments' bytes.
        let cutAlone = self.exact && !refused && (edited?.isUnchanged ?? true)

        /// The file as it was read, for --slices and --symhash to take the slices from: the edit, where one was asked
        /// and made or found nothing to make; the file read again as the table places its slices, where the editor
        /// refused one of them; else the file read here, lenient, a malformed slice said and taken as the table
        /// places it. Nil for a thin Mach-O refused, which parses no better a second time, said with its fate.
        func reading() throws -> MachOEditor.Edit? {
            if let edited {
                return edited
            }
            if refused {
                return refusedSlice ? try MachOEditor.Edit(unedited: read, opened: Universal.open(read)) : nil
            }
            guard let opened = try self.universal(of: read, subject: subject, fate: fate) else {
                refused = true
                return nil
            }
            return MachOEditor.Edit(unedited: read, opened: opened)
        }

        switch self.mode {
        case let .file(hashes):
            // The file as it is, then as the edits left it, one artifact named for them as unsign and unpack name
            // theirs, or none.
            let artifacts = edited.map { ArtifactWriter.whole(of: $0, exact: cutAlone) } ?? []
            return try self.artifactDigests(artifacts, subject: subject, whole: {
                try self.fileDigests(read, hashes: hashes, caveat: { subject.inform($0) })
            }, digests: Self.byteDigests(hashes, subject: subject))
        case let .slices(hashes):
            // The file as it is, then as the edits left it whole, then each slice's states; a thin file's whole is its
            // last state, printed once.
            let reading = try reading()
            let whole = reading.flatMap { $0.archs == nil ? nil : ArtifactWriter.whole(of: $0, exact: cutAlone) } ?? []
            let slices = reading.map(ArtifactWriter.slices) ?? []
            return try self.artifactDigests(whole + slices, subject: subject, whole: {
                try self.fileDigests(read, hashes: hashes, caveat: { subject.inform($0) })
            }, digests: Self.byteDigests(hashes, subject: subject))
        case let .symhash(hashes, separator, sortSymbols):
            // The same states, their symbols; a thin file's own come first, as it is, and a universal file's slices
            // as the table places them are states of their own.
            let reading = try reading()
            return try self.artifactDigests(reading.map(ArtifactWriter.slices) ?? [], subject: subject, whole: {
                // A thin file's own symbols, unless the editor refused it, which was said: a file that does not parse
                // as it is, cut short of its last page say, is said to have none where the edits padded it and went on.
                guard let reading, reading.archs == nil, !refused else {
                    return []
                }
                do {
                    // The file as it is, read the once where nothing padded it; padded, it is read again, to say why
                    // it does not parse as it is.
                    guard case let .thin(image) = try reading.source === read ? reading.opened : Universal.open(read) else {
                        return []
                    }
                    return try SymHash.digests(of: image, algorithms: hashes, separator: separator, sortSymbols: sortSymbols, caveat: { subject.inform($0) }).map { DigestResult(digest: $0.digest, algorithm: $0.hash.algorithm) }
                } catch {
                    subject.warn(error, fate: "no symhash as it is")
                    return []
                }
            }, digests: { bytes, label in
                try StateDigests(digests: SymHash.digests(of: bytes, algorithms: hashes, separator: separator, sortSymbols: sortSymbols, caveat: { subject.inform($0, arch: label) }), identity: nil)
            })
        case let .xarToc(hashes, decompress):
            return try XARParser.hashToc(file, algorithms: hashes, decompress: decompress, caveat: { subject.inform($0) }).map { DigestResult(digest: $0.digest, algorithm: $0.hash.algorithm) }
        case .cdhash:
            return try self.cdHashDigests(file, subject: subject, unedited: unedited)
        }
    }

    /**
     The lines of each slice's cdhashes, and the warnings about its signature (`MachO.CDHashes`).

     ```
     slice                        lines                        warning on stderr
     ---------------------------  ---------------------------  ---------------------------------------
     signed, valid signature      embedded                     none
     signed, bytes appended       embedded                     the appended bytes
     signed, invalid signature    embedded (INVALID, red)      the pages that fail, and what they hold
                                  then REHASHED (dimmed)
     signed, signature rejected   REHASHED (INVALID, dimmed)   the signature is rejected
     unsigned                     ADHOC (dimmed)               none
     ```

     A signed slice has one embedded line per code directory. The hash type is shown only when it has several.

     An invalid slice gets one warning, even when several of its directories fail. The warning lists the pages of
     code that do not hash to their slots, with the segments and sections that each page holds.

     The REHASHED line of a directory follows its embedded line: expected, then rehashed. A directory has no
     REHASHED line when all its hashes hold (`MachO.EmbeddedCDHash.rehashed`).

     With --match, each line is compared on its own (`lines(for:reporter:)`). So --match finds a slice by its
     embedded cdhash, by its rehashed cdhash, or by both.

     ADHOC is only for an unsigned slice. With --unsign, the signature is removed before this function: the slice
     is then unsigned, and its ADHOC cdhash is the one of the code before signing.

     Bytes appended past a signed image only get a warning. The signature is still valid, so the cdhash is not
     labeled INVALID.

     With --exact, an unsigned slice is cut at its logical end before its ad-hoc cdhash is computed.

     A slice of a universal file that does not parse is reported after its architecture and left out.

     `unedited` is what the editor refused before. It is reported here unless a slice is left out, or the file
     refused, for that very fault: one fault is reported once.
     */
    private func cdHashDigests(_ file: File, subject: Reporter.Subject, unedited: Error?) throws -> [DigestResult] {
        var refusals: [SliceError] = []
        let slices = try CDHash.hash(file, path: subject.path, exact: self.exact, refused: { refusals.append($0) })

        // The editor's refusal, unless a slice is left out below for the same fault: the file is hashed as it is.
        if let unedited, !refusals.contains(where: { $0.arch == (unedited as? SliceError)?.arch && File.message(for: $0) == File.message(for: unedited) }) {
            subject.warn(unedited, fate: "hashed as it is")
        }

        // A slice at fault is reported and left out, and the others are hashed: hash mode hashes every file, and
        // a slice no loader picks must not keep the others' cdhashes from being read.
        for refusal in refusals {
            subject.warn("\(File.message(for: refusal)), left out", arch: refusal.arch)
        }

        var lines: [DigestResult] = []
        for slice in slices {
            /**
             One output line for a cdhash of this slice. The label is the architecture, then the tags that are
             not nil. The INVALID tag is for an invalid signature, so the line agrees with the warning on stderr.
             */
            func line(_ digest: String, _ tags: String?..., tint: Tint) -> DigestResult {
                let label = ([slice.arch] + tags).compactMap(\.self).joined(separator: ", ")
                return DigestResult(digest: digest, algorithm: .cdhash, label: label.isEmpty ? nil : label, tint: tint)
            }

            switch slice.cdhashes {
            case .none:
                // `CDHash.hash` leaves these slices out.
                continue
            case let .unsigned(adhoc):
                lines.append(line(adhoc, "ADHOC", tint: .adhoc))
            case let .rejected(rehashed):
                subject.warn("signature rejected (no code directory loads), hashed up to the signature", arch: slice.arch)
                lines.append(line(rehashed, "INVALID", "REHASHED", tint: .rehashed))
            case let .signed(embedded, strictFault):
                if embedded.contains(where: \.invalid) {
                    // Use the failed pages of the strongest directory that has some.
                    let pages = embedded.compactMap(\.failed).first.map { ": \(Self.describe($0))" } ?? ""
                    subject.warn("invalid signature (code or signature have been modified)" + pages, arch: slice.arch)
                } else if let strictFault {
                    subject.warn("\(strictFault), which strict validation refuses; the signature holds", arch: slice.arch)
                }
                // The hash type is shown only when the slice has several embedded cdhashes. An invalid one is red,
                // and its rehashed cdhash follows.
                let several = embedded.count > 1
                for cdhash in embedded {
                    let type = several ? cdhash.type : nil
                    lines.append(line(cdhash.hash, cdhash.invalid ? "INVALID" : nil, type, tint: cdhash.invalid ? .invalid : .none))
                    if let rehashed = cdhash.rehashed {
                        lines.append(line(rehashed, "REHASHED", type, tint: .rehashed))
                    }
                }
            }
        }
        return lines
    }

    /**
     The text of a warning for the pages of code that do not hash to their slots.

     It starts with the number of failed pages. Then each run of failed pages follows, with its page numbers, its
     offset in the slice, and the names of what it holds.

     ```
     3 of 12 pages do not hash to their slots: page 1 at 0x4000, holding __TEXT,__text, __TEXT,__const; pages 3
     to 4 at 0xc000, holding __DATA,__data
     ```

     The hash of a page only shows that the page changed, not which bytes. So the names are everything the page
     holds, not only what changed.

     Long lists are cut. The pages of runs that are not listed are only counted ("38 more pages"). A list of names
     stops after `listedNames` names, with "…".
     */
    static func describe(_ failed: MachO.FailedPages) -> String {
        let head = failed.count == 1
            ? "1 of \(String(failed.total, pluralizing: "page")) does not hash to its slot"
            : "\(failed.count) of \(String(failed.total, pluralizing: "page")) do not hash to their slots"
        var runs = failed.runs.map { run in
            let pages = run.slots.count == 1 ? "page \(run.slots.lowerBound)" : "pages \(run.slots.lowerBound) to \(run.slots.upperBound - 1)"
            let names = run.contents.prefix(Self.listedNames).joined(separator: ", ") + (run.contents.count > Self.listedNames ? "…" : "")
            return "\(pages) at \(run.bytes.lowerBound.hex)" + (names.isEmpty ? "" : ", holding \(names)")
        }
        // The number of failed pages in the runs that are not listed.
        let unlisted = failed.count - failed.runs.reduce(0) { $0 + $1.slots.count }
        if unlisted > 0 {
            runs.append(String(unlisted, pluralizing: "more page"))
        }
        return "\(head): \(runs.joined(separator: "; "))"
    }

    /// The maximum number of names that a warning lists for one run of pages.
    private static let listedNames = 8

    /**
     The digests of a file, then of its `artifacts`, the states `thinr`, `unsign` and `unpack` write
     (`ArtifactWriter.slices`, `ArtifactWriter.whole`), one line per state, each labeled by its artifact's name,
     `unsigned`, `x86_64`, `x86_64, exact, unsigned`: a digest matches an artifact's and tells which state it is, in
     every mode, --slices or not. `whole` makes the first lines, the file as it is on disk, which a file nothing was
     done to prints alone, as it always did. `digests` makes one state's digests, of its bytes or of their symbols,
     with the state's size and SHA-256 for the comparison below where the read that digested the state has them, as
     the byte hashes' does, or nil, as a symhash's, which then takes a read of its own when a file is in place.

     A file found in place of an artifact, `ls_x86_64_unsigned` beside `ls`, is compared to the state by size and
     SHA-256, as `thinr` compares before writing: the same bytes are noted in the unified log; different ones are
     digested too, under their own path, and said on standard error and in the log with both identities, so a stale
     artifact shows beside its state and matches by what it holds. A file in place that cannot be read is said the
     same way, and the state stands.
     */
    private func artifactDigests(_ artifacts: [Artifact], subject: Reporter.Subject, whole: () throws -> [DigestResult], digests: (_ bytes: File, _ label: String) throws -> StateDigests) throws -> [DigestResult] {
        var results = try whole()
        for artifact in artifacts {
            let label = artifact.label
            let state: StateDigests
            do {
                state = try digests(artifact.bytes, label)
            } catch {
                // A slice as the table places it that is no Mach-O for symhash to read, say: said, and left out.
                subject.warn("\(File.message(for: error)), left out", arch: label)
                continue
            }
            results += state.digests.map { DigestResult(digest: $0.digest, algorithm: $0.hash.algorithm, label: label) }

            // A file in place of the artifact, the same bytes or not.
            let target = subject.path + artifact.suffix
            do {
                guard let found = try Self.inPlace(at: target) else {
                    continue
                }
                let identity = try ArtifactWriter.identity(of: found)
                let expected = try state.identity ?? ArtifactWriter.identity(of: artifact.bytes)
                guard identity != expected else {
                    logger.info("\(target, privacy: .public): in place, \(identity.description, privacy: .public)")
                    continue
                }
                subject.warn("exists and differs, \(identity) where the state is \(expected)", at: target)
                results += try digests(found, label).digests.map { DigestResult(digest: $0.digest, algorithm: $0.hash.algorithm, path: target) }
            } catch {
                subject.warn(File.message(for: error), at: target)
            }
        }
        return results
    }

    /// One state's digests, under the byte hashes or the symhash, with its size and SHA-256 where the read that
    /// digested it has them, the byte hashes' from their one read; nil for a symhash's, read when a file is in place.
    private struct StateDigests {
        let digests: [ByteHash.Digest]
        let identity: ArtifactWriter.Identity?
    }

    /**
     The regular file under `path`, in place of an artifact, for `artifactDigests` to compare to the state it stands
     for: nil where there is none, or something else, a symbolic link say, which is left alone as `ArtifactWriter`
     leaves it.
     */
    private static func inPlace(at path: String) throws -> File? {
        var info = stat()
        guard unsafe lstat(path, &info) == 0 else {
            guard errno == ENOENT || errno == ENOTDIR else {
                throw Errno(rawValue: errno)
            }
            return nil
        }
        guard info.st_mode & S_IFMT == S_IFREG else {
            return nil
        }
        return try File(path: path)
    }

    /**
     What `artifactDigests` digests a state's bytes by under the byte hashes: `hashes`, and SHA-256 for the comparison
     with a file in place, in the one read; what TLSH leaves out goes to `subject`, after the state's label.
     */
    private static func byteDigests(_ hashes: [ByteHash], subject: Reporter.Subject) -> (_ bytes: File, _ label: String) throws -> StateDigests {
        let hashed = hashes.contains { $0.algorithm == .sha256 } ? hashes : hashes + [ByteHash(.sha256)!] // nil for cdhash alone
        return { bytes, label in
            let all = try ByteHash.digests(hashed, bytes, caveat: { subject.inform($0, arch: label) })
            let digest = all.first { $0.hash.algorithm == .sha256 }?.digest ?? ""
            return StateDigests(digests: all.filter { digest in hashes.contains { $0.algorithm == digest.hash.algorithm } }, identity: ArtifactWriter.Identity(size: bytes.size, digest: digest))
        }
    }

    /**
     `file` as `Universal` opens it, each architecture of a universal file read as a thin Mach-O, as Security's
     `Universal` places a `MachO` at its offset: a malformed slice is said to `subject` after its name
     (`Universal.named`), --exact or not, and hashed as the table places it, as `lipo -thin` takes it, since hash mode
     hashes every file. A thin Mach-O that does not parse is said the same way, with `fate`, and is nil: neither
     universal nor an image to read. A file that cannot be read throws. Only the headers are read, and once: the table
     goes on as it was read here.
     */
    private func universal(of file: File, subject: Reporter.Subject, fate: String) throws -> Universal? {
        let universal: Universal
        do {
            universal = try Universal.open(file)
        } catch where File.isReadError(error) {
            throw error
        } catch {
            subject.warn(error, fate: fate)
            return nil
        }
        // Under --symhash such a slice has no symbols to hash: it is reported once, where it is left out.
        if case .symhash = self.mode {
            return universal
        }
        if case let .fat(table) = universal {
            for slice in Universal.named(table.archs) {
                do {
                    _ = try MachO(file, offset: slice.arch.offset, length: slice.arch.length)
                } catch {
                    subject.warn("\(File.message(for: error)), hashed as the table places it", arch: slice.name)
                }
            }
        }
        return universal
    }

    /**
     The digests of the whole file as it is, read once for every hash, unlabeled: the first lines of every file, and
     the only ones of a file the flags do nothing to. The --exact cut is a state of its own (`Artifact`).
     */
    private func fileDigests(_ file: File, hashes: [ByteHash], caveat: (String) -> Void) throws -> [DigestResult] {
        try ByteHash.digests(hashes, file, caveat: caveat).map { DigestResult(digest: $0.digest, algorithm: $0.hash.algorithm) }
    }
}
