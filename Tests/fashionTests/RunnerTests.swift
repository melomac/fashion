@testable import fashion
import MachO
import os
import System
import XCTest

/**
 The exit-code contract: 0 when every path hashed, 2 when any path could not be hashed.
 */
final class RunnerTests: XCTestCase {
    private func run(_ url: URL, algorithm: Algorithm = .sha256, slices: Bool = false) throws -> Int32 {
        let arguments = [url.path, "--algo", algorithm.rawValue, "--quiet", "--sort"] + (slices ? ["--slices"] : [])
        return try Hasher.parse(arguments).scan()
    }

    /// A thin arm64 Mach-O with one `LC_SYMTAB`, its load-command table declared `overhang` bytes past the file's end.
    private func machO(overhang: UInt32 = 0) -> Data {
        var data = Data()
        data.appendUInt32(MH_MAGIC_64)
        data.appendInt32(CPU_TYPE_ARM64)
        data.appendInt32(0)
        data.appendUInt32(UInt32(MH_EXECUTE))
        data.appendUInt32(1) // ncmds
        data.appendUInt32(24 + overhang) // sizeofcmds
        data.appendUInt32(0)
        data.appendUInt32(0)
        data.appendUInt32(UInt32(LC_SYMTAB))
        data.appendUInt32(24)
        data.appendUInt32(56) // symoff
        data.appendUInt32(0) // nsyms
        data.appendUInt32(56) // stroff
        data.appendUInt32(0) // strsize
        return data
    }

    /**
     A one-architecture universal binary wrapping `slice` at offset 64, declared `size` bytes long when the file is
     extended past `slice` afterwards.
     */
    private func fat(wrapping slice: Data, size: Int? = nil) -> Data {
        var data = Data()
        data.appendUInt32BE(FAT_MAGIC)
        data.appendUInt32BE(1)
        data.appendInt32BE(CPU_TYPE_ARM64)
        data.appendInt32BE(0)
        data.appendUInt32BE(64)
        data.appendUInt32BE(UInt32(size ?? slice.count))
        data.appendUInt32BE(0)
        data.append(Data(repeating: 0, count: 64 - data.count))
        data.append(slice)
        return data
    }

    private func write(_ data: Data, name: String) throws -> URL {
        let url = FileManager.default.temporaryDirectory / "fashion-runner-\(name)-\(UUID())"
        try data.write(to: url)
        return url
    }

    /**
     Hash threads finish out of order, the large files last: --sort must still print in path order.
     */
    func testSortedOutputDoesNotDependOnJobs() throws {
        let binary = try fashionExecutable()
        let directory = FileManager.default.temporaryDirectory / "fashion-runner-sort-\(UUID())"
        try FileManager.default.createDirectory(at: directory / "sub", withIntermediateDirectories: true)
        defer {
            try? FileManager.default.removeItem(at: directory)
        }
        for index in 0 ..< 300 {
            let size = index % 25 == 0 ? 4 << 20 : 1
            let name = index % 3 == 0 ? "sub/\(index)" : "f\(index)"
            try Data(repeating: UInt8(index % 256), count: size).write(to: directory / name)
        }

        func run(jobs: Int) throws -> [String] {
            let process = Process()
            process.executableURL = binary
            process.arguments = ["--sort", "-j", "\(jobs)", directory.path]
            let stdout = Pipe()
            process.standardOutput = stdout
            try process.run()
            let output = stdout.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return String(decoding: output, as: UTF8.self).split(separator: "\n").map(String.init)
        }

        let sequential = try run(jobs: 1)
        XCTAssertEqual(sequential.count, 300)
        let paths = sequential.map { String($0.split(separator: "  ", maxSplits: 1)[1]) }
        XCTAssertEqual(paths, naturallySorted(paths))
        XCTAssertEqual(try run(jobs: 8), sequential)
    }

    func testWellFormedMachOExitsZero() throws {
        let url = try self.write(self.machO(), name: "ok")
        defer {
            try? FileManager.default.removeItem(at: url)
        }

        let exitCode = try self.run(url, algorithm: .cdhash)
        XCTAssertEqual(exitCode, 0)
    }

    func testMalformedMachOSetsExitCode2() throws {
        let url = try self.write(self.machO(overhang: 8), name: "bad")
        defer {
            try? FileManager.default.removeItem(at: url)
        }

        // A mode that parses the Mach-O reports it; plain hashing of the raw bytes does not care.
        let parsed = try self.run(url, algorithm: .cdhash)
        XCTAssertEqual(parsed, 2)
        let raw = try self.run(url)
        XCTAssertEqual(raw, 0)
    }

    /**
     A thin Mach-O that does not parse is hashed as it is under every flag, said once on standard error, uncounted,
     so the run succeeds: hash mode hashes every file. Under --symhash it has no symhash, said in those words, and
     prints nothing.
     */
    func testAMalformedThinMachOIsHashedAsItIs() throws {
        let bad = try self.write(self.machO(overhang: 8), name: "thin-bad")
        defer {
            try? FileManager.default.removeItem(at: bad)
        }
        let digest = try XCTUnwrap(ByteHash.sha256.digest(self.machO(overhang: 8)))
        let refusal = "fashion: \(bad.path): Invalid Mach-O: sizeofcmds 32 does not hold a load-command table in the 56-byte slice"
        for flags in [["--unsign"], ["--unpack"], ["--exact"], ["--slices"], ["--slices", "--unsign", "--exact"]] {
            let (status, errors) = try runFashion(flags + [bad.path])
            XCTAssertEqual(status, 0, "\(flags)")
            XCTAssertEqual(errors, [refusal + ", hashed as it is"], "\(flags)")
            let lines = try Digester(Hasher.parse([bad.path, "--quiet"] + flags)).lines(for: bad.path, reporter: Reporter(console: Console()))
            XCTAssertEqual(lines.filter { !$0.diagnostic }.map(\.text), [digest], "\(flags)")
        }
        for flags in [["--symhash"], ["--symhash", "--unpack", "--unsign"]] {
            let (status, errors) = try runFashion(flags + [bad.path])
            XCTAssertEqual(status, 0, "\(flags)")
            XCTAssertEqual(errors, [refusal + ", no symhash as it is"], "\(flags)")
            XCTAssertEqual(try Digester(Hasher.parse([bad.path] + flags)).lines(for: bad.path, reporter: Reporter(console: Console())).filter { !$0.diagnostic }.count, 0, "\(flags)")
        }
    }

    /**
     --slices reads each slice as a Mach-O: a broken one is said after its architecture, whether or not --exact is
     set, and hashed as the table places it, so the run succeeds, as hash mode hashes every file.
     */
    func testSlicesSaysAMalformedSliceInsideFat() throws {
        let bad = try self.write(self.fat(wrapping: self.machO(overhang: 8)), name: "fat-bad")
        let good = try self.write(self.fat(wrapping: self.machO()), name: "fat-ok")
        defer {
            try? FileManager.default.removeItem(at: bad)
            try? FileManager.default.removeItem(at: good)
        }

        XCTAssertEqual(try self.run(bad, slices: true), 0)
        let (status, errors) = try runFashion(["--slices", bad.path])
        XCTAssertEqual(status, 0)
        XCTAssertEqual(errors.count, 1)
        XCTAssertTrue(try XCTUnwrap(errors.first).hasPrefix("fashion: \(bad.path) ("), errors.first ?? "")
        XCTAssertTrue(try XCTUnwrap(errors.first).contains("): Invalid Mach-O: "), errors.first ?? "")
        XCTAssertTrue(try XCTUnwrap(errors.first).hasSuffix(", hashed as the table places it"), errors.first ?? "")
        let accepted = try self.run(good, slices: true)
        XCTAssertEqual(accepted, 0)
    }

    /**
     A universal file with one slice that does not parse has its other slices' cdhashes read all the same, as
     codesign reads each slice by itself. The slice at fault is reported once, after its architecture, and left
     out, and the run succeeds: a slice no loader picks must not keep every cdhash unread.

     The same under --exact and --unsign, where the editor refuses the file for the same fault: one fault is
     reported once. Under --symhash the slice is reported once too, and left out. With --unsign beside --symhash,
     the file is first said to be hashed as it is: its symbols are those of its slices as they are.
     */
    func testASliceThatDoesNotParseLeavesTheOthersTheirCDHashes() throws {
        let ls = try Data(contentsOf: URL(fileURLWithPath: "/bin/ls"))
        guard case let .fat(table) = try Universal.open(data: ls), table.count >= 2 else {
            throw XCTSkip("/bin/ls is not universal")
        }
        let named = Universal.named(table.archs)
        var data = ls
        data.store(UInt32(0x7fff_ffff), at: named[1].arch.offset + 20) // sizeofcmds, past the slice
        let bad = try self.write(data, name: "ls-bad-slice")
        defer {
            try? FileManager.default.removeItem(at: bad)
        }
        let others = try CDHash.hash(path: "/bin/ls").filter { $0.arch != named[1].name }.hashes
        XCTAssertFalse(others.isEmpty)
        let fault = "fashion: \(bad.path) (\(named[1].name)): Invalid Mach-O: sizeofcmds 2147483647 does not hold a load-command table in the \(named[1].arch.length)-byte slice"

        for flags in [[], ["--exact"], ["--unsign"]] {
            let (status, errors) = try runFashion(["--algo", "cdhash"] + flags + [bad.path])
            XCTAssertEqual(status, 0, "\(flags)")
            XCTAssertEqual(errors, [fault + ", left out"], "\(flags)")
            let lines = try Digester(Hasher.parse([bad.path, "--algo", "cdhash", "--quiet"] + flags)).lines(for: bad.path, reporter: Reporter(console: Console()))
            XCTAssertEqual(lines.filter { !$0.diagnostic }.map(\.text), others, "\(flags)")
        }
        // With no word to hand a refusal to, it is thrown after its architecture.
        XCTAssertThrowsError(try CDHash.hash(path: bad.path)) { error in
            XCTAssertEqual((error as? SliceError)?.arch, named[1].name)
        }

        for (flags, said) in [(["--symhash"], [fault + ", left out"]), (["--symhash", "--unsign"], [fault + ", the file hashed as it is", fault + ", left out"])] {
            let (status, errors) = try runFashion(flags + [bad.path])
            XCTAssertEqual(status, 0, "\(flags)")
            XCTAssertEqual(errors, said, "\(flags)")
        }
    }

    /**
     Two slices of one architecture, which the kernel refuses, are told apart in cdhash mode as in every other: the
     second is numbered, `x86_64_2`.
     */
    func testCDHashModeNumbersTheSecondSliceOfAnArchitecture() throws {
        let ls = try Data(contentsOf: URL(fileURLWithPath: "/bin/ls"))
        guard case let .fat(table) = try Universal.open(data: ls), let first = table.first else {
            throw XCTSkip("/bin/ls is not universal")
        }
        let slice = (cpuType: first.cpuType, cpuSubtype: first.cpuSubtype, data: Universal.sliceData(fileData: ls, arch: first), align: 14)
        XCTAssertEqual(try CDHash.hash(fixture: makeUniversal([slice, slice])).map(\.arch), [first.name, first.name + "_2"])
    }

    /**
     --exact ends a slice where it lies in the universal file: with 100 bytes appended inside the slice, the file
     still hashes whole, then the slice as the table places it, then without them, the state thinr --exact writes.
     */
    func testExactTrimsEachSliceInPlace() throws {
        let slice = self.machO()
        let fat = self.fat(wrapping: slice + Data(repeating: 0x41, count: 100))
        let url = try self.write(fat, name: "fat-padded")
        defer {
            try? FileManager.default.removeItem(at: url)
        }

        let digester = try Digester(Hasher.parse([url.path, "--slices", "--exact", "--quiet"]))
        let lines = digester.lines(for: url.path, reporter: Reporter(console: Console())).map(\.text)
        XCTAssertEqual(lines, try [ByteHash.sha256.digest(fat), ByteHash.sha256.digest(slice + Data(repeating: 0x41, count: 100)), ByteHash.sha256.digest(slice)])
    }

    /**
     Greens by quarters of the way to --score: with 40, a TLSH distance of 0 is full green, then darker each 10.
     */
    func testFuzzyMatchTint() throws {
        func sgr(_ arguments: [String], _ scores: [Int]) throws -> [String?] {
            let digester = try Digester(Hasher.parse(["x"] + arguments))
            return scores.map { digester.matchTint($0, algorithm: digester.algorithms[0]).sgr() }
        }
        let greens = ["38;5;46", "38;5;40", "38;5;34", "38;5;28", "38;5;22"]
        XCTAssertEqual(try sgr(["--algo", "tlsh"], [0, 10, 20, 30, 40]), greens)
        XCTAssertEqual(try sgr(["--algo", "ssdeep"], [100, 85, 70, 55, 40]), greens)
        // From a TLSH distance of 300 a match is gray, whatever the threshold, and the greens stop there.
        let tlsh = "T13D338D7A3B0DE1A6C29CC134A5EFCB829D63F9151D7863432B91C5792FC86942F21B4B"
        XCTAssertEqual(try sgr(["--algo", "tlsh", "--score", "1000", "--match", tlsh], [0, 150, 299, 300, 1000]), ["38;5;46", "38;5;34", "38;5;22", "38;5;245", "38;5;245"])
        // Those false positives count the length: without it, the greens run to the threshold.
        XCTAssertEqual(try sgr(["--algo", "tlsh", "--score", "1000", "--match", tlsh, "--xlen"], [300, 1000]), ["38;5;34", "38;5;22"])
        XCTAssertEqual(try sgr(["--match", tlsh, "--score", "1000", "--xlen"], [300, 1000]), ["38;5;34", "38;5;22"])
        // A threshold of 100 (ssdeep) or 0 (TLSH) only matches the identical.
        XCTAssertEqual(try sgr(["--algo", "ssdeep", "--score", "100", "--match", "3:abc:def"], [100]), ["38;5;46"])
        XCTAssertEqual(try sgr(["--algo", "tlsh", "--score", "0", "--match", tlsh], [0]), ["38;5;46"])
        // An exact match has no score: full green, with any algorithm.
        XCTAssertEqual(try Digester(Hasher.parse(["x"])).matchTint(nil, algorithm: .sha256).sgr(), "38;5;46")
        XCTAssertEqual(try Digester(Hasher.parse(["x", "--algo", "cdhash"])).matchTint(nil, algorithm: .cdhash).sgr(), "38;5;46")
    }

    /**
     Targets of several algorithms in one run, each typed by its shape: every file is read once and hashed with
     each of their algorithms, and a match line shows the digest that matched, scored when fuzzy. A file that
     matches two targets prints both lines, and is named once with --quiet.
     */
    func testMixedTargetsMatchByEachShape() throws {
        let directory = FileManager.default.temporaryDirectory / "fashion-runner-mixed-\(UUID())"
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer {
            try? FileManager.default.removeItem(at: directory)
        }
        let files: [(name: String, data: Data)] = [
            ("md5", Data("hello".utf8)),
            ("sha256", Data("world".utf8)),
            ("tlsh", Data((0 ..< 1024).map { UInt8($0 % 256) })),
            ("ssdeep", Data((0 ..< 8192).map { UInt8($0 * 7 & 0xff) })),
            ("both", Data("hello world".utf8)),
            ("none", Data("nothing".utf8)),
        ]
        for file in files {
            try file.data.write(to: directory / file.name)
        }
        let digest = { (hash: ByteHash, name: String) in try XCTUnwrap(hash.digest(files.first { $0.name == name }!.data)) }
        let targets = try [
            "--match", digest(.md5, "md5"),
            "--match", digest(.sha256, "sha256").uppercased(),
            "--match", digest(.tlsh, "tlsh"),
            "--match", digest(.ssdeep, "ssdeep"),
            "--match", digest(.md5, "both"),
            "--match", digest(.sha256, "both"),
        ]

        let digester = try Digester(Hasher.parse([directory.path] + targets))
        XCTAssertEqual(digester.algorithms, [.md5, .sha256, .ssdeep, .tlsh])
        guard case let .file(hashes) = digester.mode else {
            return XCTFail("\(digester.mode)")
        }
        XCTAssertEqual(hashes, [.md5, .sha256, .ssdeep, .tlsh])

        // A TLSH target has every file hashed with TLSH, which names the files too small for it, as --algo tlsh does.
        func lines(_ name: String, _ arguments: [String] = []) throws -> [String] {
            let path = (directory / name).path
            let lines = try Digester(Hasher.parse([directory.path] + targets + arguments)).lines(for: path, reporter: Reporter(console: Console()))
            if name != "tlsh", name != "ssdeep", !arguments.contains("--quiet") {
                XCTAssertEqual(lines.filter(\.diagnostic).map(\.text), ["fashion: \(path): TLSH cannot hash: input too small (\(files.first { $0.name == name }!.data.count) bytes, minimum 50)"])
            }
            return lines.filter { !$0.diagnostic }.map(\.text)
        }
        XCTAssertEqual(try lines("md5"), try ["\(digest(.md5, "md5"))  \((directory / "md5").path)"])
        XCTAssertEqual(try lines("sha256"), try ["\(digest(.sha256, "sha256"))  \((directory / "sha256").path)"])
        XCTAssertEqual(try lines("tlsh"), try ["\(digest(.tlsh, "tlsh"))    0  \((directory / "tlsh").path)"])
        XCTAssertEqual(try lines("ssdeep"), try [OutputFormatter.formatLine(digest: digest(.ssdeep, "ssdeep"), score: 100, path: (directory / "ssdeep").path, algorithm: .ssdeep)])
        XCTAssertEqual(try lines("both"), try ["\(digest(.md5, "both"))  \((directory / "both").path)", "\(digest(.sha256, "both"))  \((directory / "both").path)"])
        XCTAssertEqual(try lines("none"), [])
        XCTAssertEqual(try lines("both", ["--quiet"]), [(directory / "both").path])
        XCTAssertEqual(try lines("tlsh", ["--quiet"]), [(directory / "tlsh").path])
        // The greens of a match follow the algorithm of the digest that matched: full for an exact one, and for an
        // ssdeep as similar as can be.
        let tints = try Digester(Hasher.parse([directory.path] + targets + ["--quiet"])).lines(for: (directory / "both").path, reporter: Reporter(console: Console())).filter { !$0.diagnostic }.map(\.tint)
        XCTAssertEqual(tints, [.match(distance: 0)])
        let scored = try Digester(Hasher.parse([directory.path] + targets)).lines(for: (directory / "ssdeep").path, reporter: Reporter(console: Console())).map(\.tint)
        XCTAssertEqual(scored, [.match(distance: 0)])

        // The run matched: exit 0; with targets no file has, 1.
        XCTAssertEqual(try Hasher.parse([directory.path, "--quiet"] + targets).scan(), 0)
        let other = try ByteHash.tlsh.digest(Data((0 ..< 1024).map { UInt8($0 * 13 % 256) }))
        XCTAssertEqual(try Hasher.parse([directory.path, "--quiet", "--match", digest(.md5, "none").replacingOccurrences(of: "0", with: "1"), "--match", XCTUnwrap(other), "--score", "0"]).scan(), 1)
    }

    /**
     --negate turns match mode around: a file no digest of which matched prints as hash mode prints it, every
     algorithm the targets name, or its path alone with --quiet; one that matched, by any of its digests, prints
     nothing, and so does one with no digest to compare. The run exits 0 when it printed, 1 when every file
     matched.
     */
    func testNegateNamesTheFilesThatMatchNone() throws {
        let directory = FileManager.default.temporaryDirectory / "fashion-runner-negate-\(UUID())"
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer {
            try? FileManager.default.removeItem(at: directory)
        }
        let files = ["md5": Data("hello".utf8), "both": Data("hello world".utf8), "none": Data("nothing".utf8)]
        for (name, data) in files {
            try data.write(to: directory / name)
        }
        let digest = { (hash: ByteHash, name: String) in try XCTUnwrap(hash.digest(files[name]!)) }
        let targets = try ["--match", digest(.md5, "md5"), "--match", digest(.sha256, "both")]
        func lines(_ name: String, _ arguments: [String] = []) throws -> [String] {
            try Digester(Hasher.parse([directory.path, "--negate"] + targets + arguments)).lines(for: (directory / name).path, reporter: Reporter(console: Console())).map(\.text)
        }
        XCTAssertEqual(try lines("md5"), [])
        XCTAssertEqual(try lines("both"), [])
        XCTAssertEqual(try lines("none"), try ["\(digest(.md5, "none"))  \((directory / "none").path)", "\(digest(.sha256, "none"))  \((directory / "none").path)"])
        XCTAssertEqual(try lines("none", ["--quiet"]), [(directory / "none").path])
        XCTAssertEqual(try lines("md5", ["--quiet"]), [])
        XCTAssertEqual(try Hasher.parse([directory.path, "--quiet", "--negate"] + targets).scan(), 0)
        XCTAssertEqual(try Hasher.parse([directory.path, "--quiet", "--negate"] + targets + ["--match", digest(.md5, "none")]).scan(), 1)

        // A file with no digest prints nothing, quiet or not: TLSH defines none of five bytes, and says so.
        let tlsh = try XCTUnwrap(ByteHash(.tlsh)?.digest(Data((0 ..< 4096).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ $0 >> 5) })))
        for arguments in [[], ["--quiet"]] {
            let said = try Digester(Hasher.parse([directory.path, "--negate", "--match", tlsh] + arguments)).lines(for: (directory / "md5").path, reporter: Reporter(console: Console()))
            XCTAssertEqual(said.filter { !$0.diagnostic }.map(\.text), [], "\(arguments)")
            XCTAssertEqual(said.filter(\.diagnostic).count, 1, "\(arguments)")
        }
    }

    /**
     A digest searched for is full green when found, whatever the algorithm, an ad-hoc cdhash included, which is
     dimmed otherwise. Without --match, lines keep their own tint.
     */
    func testExactMatchIsGreen() throws {
        let slice = self.machO()
        let url = try self.write(slice, name: "match")
        defer {
            try? FileManager.default.removeItem(at: url)
        }
        func lines(_ arguments: [String]) throws -> [Line] {
            try Digester(Hasher.parse([url.path] + arguments)).lines(for: url.path, reporter: Reporter(console: Console()))
        }

        let sha256 = try XCTUnwrap(ByteHash.sha256.digest(slice))
        XCTAssertEqual(try lines([]).map(\.tint), [.none])
        XCTAssertEqual(try lines(["--match", sha256]).map(\.tint), [.match(distance: 0)])
        XCTAssertEqual(try lines(["--match", sha256.uppercased(), "--quiet"]).map(\.tint), [.match(distance: 0)])
        XCTAssertTrue(try lines(["--match", String(sha256.dropLast()) + (sha256.hasSuffix("0") ? "1" : "0")]).isEmpty)

        let cdhash = try XCTUnwrap(CDHash.hash(data: slice))
        XCTAssertEqual(try lines(["--algo", "cdhash"]).map(\.tint), [.adhoc])
        XCTAssertEqual(try lines(["--algo", "cdhash", "--match", String(cdhash.prefix(40))]).map(\.tint), [.match(distance: 0)])
    }

    /**
     The mode flags pick the input and the shape the function: under --symhash a SHA-1 target is the SHA-1 of the
     symbol list, an ssdeep or TLSH target its ssdeep or TLSH, and the file's own SHA-1 is not looked for. Each
     matching slice prints its line, labeled, as a symhash search prints it without a target.
     */
    func testMixedTargetsUnderSymhash() throws {
        let path = "/bin/ls"
        let digests = try SymHash.compute(File(path: path), algorithms: [.sha1, .ssdeep, .tlsh], separator: ",", sortSymbols: true)
        let sha1 = try XCTUnwrap(digests.first { $0.algorithm == .sha1 }).digest
        let ssdeep = try XCTUnwrap(digests.first { $0.algorithm == .ssdeep }).digest
        let tlsh = try XCTUnwrap(digests.first { $0.algorithm == .tlsh }).digest
        func lines(_ targets: [String]) throws -> [String] {
            let digester = try Digester(Hasher.parse([path, "--symhash"] + targets.flatMap { ["--match", $0] }))
            XCTAssertEqual(digester.algorithms, Algorithm.allCases.filter { algorithm in targets.contains { Targets.shape(of: $0) == algorithm } })
            return digester.lines(for: path, reporter: Reporter(console: Console())).filter { !$0.diagnostic }.map(\.text)
        }
        /// The slices whose symhash by `algorithm` is `digest`, each as its matched line prints, with `score`.
        func matched(_ algorithm: Algorithm, _ digest: String, score: Int? = nil) -> [String] {
            digests.filter { $0.algorithm == algorithm && $0.digest == digest }.map { OutputFormatter.formatLine(digest: digest, score: score, path: $0.display(path), algorithm: algorithm) }
        }
        XCTAssertFalse(matched(.sha1, sha1).isEmpty)
        XCTAssertEqual(try lines([sha1]), matched(.sha1, sha1))
        XCTAssertEqual(try lines([tlsh]), matched(.tlsh, tlsh, score: 0))
        // The ssdeep of one slice's symbols is close to the other slices', so they match too, by their distance.
        let fuzzy = try lines([ssdeep])
        XCTAssertEqual(fuzzy.first, matched(.ssdeep, ssdeep, score: 100).first)
        XCTAssertEqual(fuzzy.count, digests.filter { $0.algorithm == .ssdeep }.count)
        XCTAssertTrue(fuzzy.allSatisfy { line in digests.contains { line.hasSuffix("  \($0.display(path))") } }, "\(fuzzy)")
        // Both algorithms match in each slice, so each prints both lines, in the algorithms' order.
        XCTAssertEqual(try lines([tlsh, sha1]), digests.filter { $0.algorithm == .sha1 && $0.digest == sha1 }.flatMap { [OutputFormatter.formatLine(digest: sha1, score: nil, path: $0.display(path), algorithm: .sha1), OutputFormatter.formatLine(digest: tlsh, score: 0, path: $0.display(path), algorithm: .tlsh)] })
        XCTAssertEqual(try lines([XCTUnwrap(ByteHash.sha1.digest(File(path: path)))]), [])
    }

    /**
     Under --xar-toc a target is a digest of the table of contents, as stored or inflated with --decompress, and
     the file's own SHA-256 is not looked for.
     */
    func testMixedTargetsUnderXarToc() throws {
        var seed: UInt32 = 1
        let toc = Data((0 ..< 1024).map { _ -> UInt8 in
            seed = seed &* 1_103_515_245 &+ 12345
            return UInt8(truncatingIfNeeded: seed >> 16)
        })
        let stored = deflate(toc)
        let url = try self.write(xarArchive(toc: stored, size: toc.count), name: "mixed.xar")
        defer {
            try? FileManager.default.removeItem(at: url)
        }
        let sha256 = try XCTUnwrap(ByteHash.sha256.digest(stored))
        let tlsh = try XCTUnwrap(ByteHash.tlsh.digest(stored))
        let inflated = try XCTUnwrap(ByteHash.tlsh.digest(toc))
        func lines(_ arguments: [String]) throws -> [String] {
            try Digester(Hasher.parse([url.path, "--xar-toc"] + arguments)).lines(for: url.path, reporter: Reporter(console: Console())).map(\.text)
        }
        XCTAssertEqual(try lines(["--match", sha256, "--match", tlsh]), ["\(sha256)  \(url.path)", "\(tlsh)    0  \(url.path)"])
        XCTAssertEqual(try lines(["--match", sha256, "--match", tlsh, "--quiet"]), [url.path])
        XCTAssertEqual(try lines(["--decompress", "--match", inflated]), ["\(inflated)    0  \(url.path)"])
        XCTAssertEqual(try lines(["--match", XCTUnwrap(ByteHash.sha256.digest(File(path: url.path)))]), [])
    }

    /**
     A Mach-O whose load commands run past its end does not parse: red. A file that cannot be read, or changed, is
     yellow.
     */
    func testMalformedFileIsRed() {
        var data = Data()
        [MH_MAGIC_64, UInt32(bitPattern: CPU_TYPE_ARM64), 0, UInt32(MH_EXECUTE), 1, 0x1000, 0, 0].forEach { data.appendUInt32($0) }
        XCTAssertThrowsError(try Universal.open(data: data)) { error in
            XCTAssertEqual(Reporter.tint(for: error).sgr(), "31")
        }
        XCTAssertEqual(Reporter.tint(for: Errno.permissionDenied).sgr(), "33")
        XCTAssertEqual(Reporter.tint(for: FileError.replaced).sgr(), "33")
    }

    /**
     A file or slice TLSH makes no digest of is named on stderr, after the slice it is, and the run still succeeds:
     the universal file has a digest, its mostly zero slice none. --quiet shortens standard output alone.
     */
    func testTLSHCaveatsDoNotFail() throws {
        let tiny = try self.write(Data("tiny file\n".utf8), name: "tlsh-tiny")
        let fat = try self.write(self.fat(wrapping: self.machO()), name: "tlsh-fat")
        defer {
            try? FileManager.default.removeItem(at: tiny)
            try? FileManager.default.removeItem(at: fat)
        }

        let (status, errors) = try runFashion(["--algo", "tlsh", "--slices", "-j", "1", tiny.path, fat.path])
        XCTAssertEqual(status, 0)
        XCTAssertEqual(errors, [
            "fashion: \(tiny.path): TLSH cannot hash: input too small (10 bytes, minimum 50)",
            "fashion: \(fat.path) (arm64): TLSH cannot hash: not enough variation in input",
        ])
        XCTAssertEqual(try runFashion(["--algo", "tlsh", "--slices", "-j", "1", "-q", tiny.path, fat.path]).errors, errors)
    }

    /**
     A slice is read from the file at its offset, never copied: a copy made every slice a hash thread held
     resident at once, gigabytes over /Applications. One larger than any earlier peak of the process shows it.
     */
    func testSlicesHashInPlace() throws {
        let before = try XCTUnwrap(Reporter.peakFootprint())
        let size = Int(before) + 64 << 20
        try XCTSkipIf(size > Int(UInt32.max), "the process's peak footprint does not fit a fat entry")
        let url = try self.write(self.fat(wrapping: self.machO(), size: size), name: "fat-big")
        defer {
            try? FileManager.default.removeItem(at: url)
        }
        // Sparse: the slice past its Mach-O header reads back as zeros, without taking memory or disk here.
        XCTAssertEqual(unsafe truncate(url.path, off_t(64 + size)), 0)

        XCTAssertEqual(try self.run(url, slices: true), 0)
        // A copy alone would reach `size`; hashing in place adds far less than the 64 MiB above `before`.
        XCTAssertLessThan(try XCTUnwrap(Reporter.peakFootprint()), Int64(size))
    }
}

/**
 The lock-guarded parts of a run, driven from threads the way the walker and the hash threads drive them, with stdout
 and stderr sent into pipes like `fashion | sort 2>errors`, or into a pty like a terminal: every line comes out whole,
 in index order with --sort, and the counts add up. The in-process side of the spawned runs above, where
 ThreadSanitizer sees the locking: `swift test --sanitize=thread --scratch-path .build/tsan`.
 */
final class RunnerConcurrencyTests: XCTestCase {
    /**
     The lines `body` writes to the process's `fd` (stdout or stderr), sent into a pipe like `fashion | sort` and read as
     they come, at the writers' QoS, so a full pipe never has a hash thread wait on a lower thread. A Console looks at
     its descriptors once: `body` makes its own.
     */
    private func piped(_ fd: Int32, _ body: () throws -> Void) throws -> [String] {
        var ends: [Int32] = [-1, -1]
        XCTAssertEqual(unsafe Darwin.pipe(&ends), 0)
        let (readEnd, writeEnd) = (ends[0], ends[1])
        let collected = OSAllocatedUnfairLock(initialState: Data())
        let reading = self.collect(readEnd, into: collected)

        let saved = dup(fd)
        XCTAssertNotEqual(saved, -1)
        dup2(writeEnd, fd)
        close(writeEnd)
        let result = Result(catching: body)
        dup2(saved, fd)
        close(saved)
        reading.wait()
        try result.get()
        return String(decoding: collected.withLock { $0 }, as: UTF8.self).split(separator: "\n").map(String.init)
    }

    /**
     Read `fd` to its end on a thread at the writers' QoS, so a full pipe never has a hash thread wait on a lower
     thread, appending to `collected`. With `pause`, the reader stops for that many microseconds after every 16 ms of
     reading, as an emulator does while it draws a frame, and as busy as one.
     */
    private func collect(_ fd: Int32, pause: useconds_t = 0, into collected: OSAllocatedUnfairLock<Data>) -> DispatchGroup {
        let reading = DispatchGroup()
        DispatchQueue.global(qos: .userInitiated).async(group: reading) {
            var buffer = [UInt8](repeating: 0, count: 64 << 10)
            var drawn = ContinuousClock.now
            while true {
                // 0 at the end of a pipe, -1 (EIO) once a pty's last slave descriptor is closed.
                let count = unsafe Darwin.read(fd, &buffer, buffer.count)
                guard count > 0 else {
                    break
                }
                let chunk = Data(buffer.prefix(count))
                collected.withLock { $0.append(chunk) }
                if pause > 0, ContinuousClock.now - drawn >= .milliseconds(16) {
                    let deadline = ContinuousClock.now + .microseconds(Int(pause))
                    while ContinuousClock.now < deadline {}
                    drawn = ContinuousClock.now
                }
            }
            close(fd)
        }
        return reading
    }

    /**
     The lines `body` writes to `fds` (stdout, stderr or both), sent into a pty like a terminal and read from its master
     as they come, pausing like an emulator with `pause` (see `collect`); a pty hands the reader 1 KiB per read, so a
     pause has the writer wait within a few lines. Tints are kept: `plain(_:)` takes them off. A Console looks at its
     descriptors once: `body` makes its own.
     */
    private func terminal(_ fds: [Int32], pause: useconds_t = 0, _ body: () throws -> Void) throws -> [String] {
        let master = posix_openpt(O_RDWR | O_NOCTTY)
        guard master != -1, grantpt(master) == 0, unlockpt(master) == 0, let name = unsafe ptsname(master) else {
            throw Errno(rawValue: errno)
        }
        let slave = unsafe open(String(cString: name), O_RDWR | O_NOCTTY)
        guard slave != -1 else {
            close(master)
            throw Errno(rawValue: errno)
        }
        let collected = OSAllocatedUnfairLock(initialState: Data())
        let reading = self.collect(master, pause: pause, into: collected)

        let saved = fds.map { dup($0) }
        for fd in fds {
            dup2(slave, fd)
        }
        close(slave)
        let result = Result(catching: body)
        for (fd, original) in zip(fds, saved) {
            dup2(original, fd)
            close(original)
        }
        reading.wait()
        try result.get()
        // The pty's output processing ends each line with CR LF, or with CR CR LF: when the reader is behind and
        // the pty's output queue fills between the two, the kernel writes both again. Matched by scalars: CR LF is
        // one Character, which holds neither.
        return String(decoding: collected.withLock { $0 }, as: UTF8.self)
            .split(separator: /\r+\n/.matchingSemantics(.unicodeScalar)).map(String.init)
    }

    /**
     A line as written, without the tint a terminal got it in.
     */
    private static func plain(_ line: String) -> String {
        line.replacing(/\u{1B}\[[0-9;]*m/, with: "")
    }

    /**
     `body` on `count` threads at the hash threads' QoS, each given its number; the group ends when the last returns.
     */
    private func start(_ count: Int, _ body: @escaping @Sendable (Int) -> Void) -> DispatchGroup {
        let group = DispatchGroup()
        for number in 0 ..< count {
            group.enter()
            let thread = Thread {
                body(number)
                group.leave()
            }
            thread.qualityOfService = .userInitiated
            thread.start()
        }
        return group
    }

    /**
     Wait for the threads of `group`, failing the test rather than hanging it when they are stuck.
     */
    private func finish(_ group: DispatchGroup, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(group.wait(timeout: .now() + 10), .success, "threads still running", file: file, line: line)
    }

    private func run(_ count: Int, _ body: @escaping @Sendable (Int) -> Void, file: StaticString = #filePath, line: UInt = #line) {
        self.finish(self.start(count, body), file: file, line: line)
    }

    /**
     Two lines for most files, like a two-architecture binary with --slices; none for every tenth, like a file that
     cannot be read.
     */
    private static func lines(of index: Int) -> [Line] {
        index % 10 == 9 ? [] : [Line(text: "\(index)  /\(index)"), Line(text: "\(index)  /\(index) (arm64)")]
    }

    // MARK: - Output

    /**
     Hash threads finish files in any order: with --sort a file's lines wait for every earlier file and come out in
     index order, a file's lines together, whichever thread ends up printing them. A file that prints nothing still
     lets the next one through.
     */
    func testSortedOutputPrintsEachFileWholeInIndexOrder() throws {
        let files = 2000
        let hashers = 8
        let lines = try self.piped(STDOUT_FILENO) {
            let console = Console()
            let output = Output(sorted: true, activity: "hashing", console: console, reporter: Reporter(console: console), trap: nil)
            let hashing = self.start(hashers) { number in
                for index in stride(from: number, to: files, by: hashers).shuffled() {
                    output.started(index, path: "/\(index)")
                    output.finished(index, lines: Self.lines(of: index))
                }
            }
            // The status timer reads what is held and being hashed while that goes on.
            let ticking = self.start(1) { _ in
                while hashing.wait(timeout: .now()) == .timedOut {
                    output.showStatus()
                    usleep(100)
                }
            }
            self.finish(hashing)
            self.finish(ticking)
            XCTAssertTrue(output.printedAny)
        }
        XCTAssertEqual(lines, (0 ..< files).flatMap { Self.lines(of: $0).map(\.text) })
    }

    /**
     Without --sort a finished file prints at once, its lines still together.
     */
    func testUnsortedOutputPrintsEachFileWholeAsFinished() throws {
        let files = 2000
        let hashers = 8
        let lines = try self.piped(STDOUT_FILENO) {
            let console = Console()
            let output = Output(sorted: false, activity: "hashing", console: console, reporter: Reporter(console: console), trap: nil)
            XCTAssertFalse(output.printedAny)
            self.run(hashers) { number in
                for index in stride(from: number, to: files, by: hashers) {
                    output.finished(index, lines: Self.lines(of: index))
                }
            }
            XCTAssertTrue(output.printedAny)
        }
        let expected = (0 ..< files).flatMap { Self.lines(of: $0).map(\.text) }
        XCTAssertEqual(lines.count, expected.count)
        XCTAssertEqual(Set(lines), Set(expected))
        // Each file's two lines are adjacent, the whole-file line first.
        for first in stride(from: 0, to: lines.count - 1, by: 2) {
            XCTAssertEqual(lines[first + 1], lines[first] + " (arm64)")
        }
    }

    /**
     A hash thread prints a file's lines through Output and its diagnostics through Reporter while the others do
     the same: Output's one printer at a time and Reporter's lock keep each stream's lines whole, well past the
     `PIPE_BUF` (512 bytes) a pipe keeps a single write whole up to. The stdout lines go far past it; the stderr
     lines stay under it, where a line the unified log copies to stderr under Xcode (`OS_ACTIVITY_DT_MODE`) cannot
     cut one.
     */
    func testCallersLocksKeepLongLinesWhole() throws {
        let hashers = 8
        let files = 100
        let long = String(repeating: "x", count: 4000)
        var errors: [String] = []
        let lines = try self.piped(STDOUT_FILENO) {
            errors = try self.piped(STDERR_FILENO) {
                let console = Console()
                let reporter = Reporter(console: console)
                let output = Output(sorted: false, activity: "hashing", console: console, reporter: reporter, trap: nil)
                self.run(hashers) { number in
                    for file in 0 ..< files {
                        let path = "/\(number)/\(file)"
                        output.finished(number * files + file, lines: [Line(text: "\(long)  \(path)")])
                        reporter.emit(reporter.warn(path: path, message: "warned"))
                    }
                }
            }
        }
        var paths: Set<String> = []
        for number in 0 ..< hashers {
            for file in 0 ..< files {
                paths.insert("/\(number)/\(file)")
            }
        }
        XCTAssertEqual(lines.count, paths.count)
        XCTAssertEqual(Set(lines), Set(paths.map { "\(long)  \($0)" }))
        let diagnostics = errors.filter { $0.hasPrefix("fashion: /") }
        XCTAssertEqual(diagnostics.count, paths.count)
        XCTAssertEqual(Set(diagnostics), Set(paths.map { "fashion: \($0): warned" }))
    }

    /**
     A file's yellow or red line is queued with its own lines, so on a terminal, where stdout and stderr meet, it
     comes out right before them, in index order with --sort, however the hash threads interleave. Every third file
     has one; every tenth prints nothing else, like a file TLSH makes no digest of.
     */
    func testDiagnosticsPrintWithTheirFileOnATerminal() throws {
        let files = 500
        let hashers = 8
        let lines = try self.terminal([STDOUT_FILENO, STDERR_FILENO]) {
            let console = Console()
            let reporter = Reporter(console: console)
            let output = Output(sorted: true, activity: "hashing", console: console, reporter: reporter, trap: nil)
            // Every file's lines, warnings first, before any is printed: under Xcode the unified log is copied to
            // stderr too (OS_ACTIVITY_DT_MODE), and a copy written while a batch of lines goes out could cut one.
            let prepared = (0 ..< files).map { index in
                (index % 3 == 0 ? [reporter.warn(path: "/\(index)", message: "warned")] : []) + Self.lines(of: index)
            }
            self.run(hashers) { number in
                for index in stride(from: number, to: files, by: hashers).shuffled() {
                    output.finished(index, lines: prepared[index])
                }
            }
            XCTAssertTrue(output.printedAny)
        }
        var expected: [String] = []
        for index in 0 ..< files {
            if index % 3 == 0 {
                expected.append("fashion: /\(index): warned")
            }
            expected += Self.lines(of: index).map(\.text)
        }
        // Only fashion's own lines: the log copies under Xcode come before them, and are not among them.
        let own = Set(expected)
        XCTAssertEqual(lines.map(Self.plain).filter(own.contains), expected)
    }

    /**
     In match mode, files that only have diagnostics have not matched: the run exits 1 like one that printed
     nothing. Off a terminal the diagnostic goes out at once, as it comes, through Reporter.
     */
    func testDiagnosticsAloneLeaveNothingPrinted() throws {
        let lines = try self.piped(STDERR_FILENO) {
            let console = Console()
            let reporter = Reporter(console: console)
            let output = Output(sorted: false, activity: "hashing", console: console, reporter: reporter, trap: nil)
            output.finished(0, lines: [reporter.inform(path: "/0", message: "informed")])
            output.finished(1, lines: [])
            XCTAssertFalse(output.printedAny)
        }
        XCTAssertEqual(lines.filter { $0.hasPrefix("fashion: /") }, ["fashion: /0: informed"])
    }

    /**
     Eight hashers, 25 µs of work and two lines per file, print to a pty whose reader stops for 8 ms after every
     16 ms of reading, a third of the time, as an emulator does while it draws a frame. With the output lock held
     across the write, every hasher waited out each pause within a few lines: 3.5 s. With the lines queued they
     run on: 1 s, most of it the pty's 1 KiB round trips. Measured, so a change to Output or Console shows what
     it costs here. The round trips jitter by some 13% run to run, more than the 10% a baseline allows by default:
     one recorded in Xcode needs its maximum deviation raised to hold.
     */
    func testHashersRunOnWhileTheTerminalDraws() {
        let files = 100_000
        let hashers = 8
        let expected = (0 ..< files).reduce(0) { $0 + Self.lines(of: $1).count }
        self.measure {
            do {
                let lines = try self.terminal([STDOUT_FILENO], pause: 8000) {
                    let console = Console()
                    let output = Output(sorted: false, activity: "hashing", console: console, reporter: Reporter(console: console), trap: nil)
                    self.run(hashers) { number in
                        for index in stride(from: number, to: files, by: hashers) {
                            let deadline = ContinuousClock.now + .microseconds(25)
                            while ContinuousClock.now < deadline {}
                            output.finished(index, lines: Self.lines(of: index))
                        }
                    }
                }
                XCTAssertEqual(lines.count, expected)
            } catch {
                XCTFail("\(error)")
            }
        }
    }

    // MARK: - Reporter

    /**
     Hash threads count files and report, warn and inform at once, while the status line reads the counts and ⌃T
     asks for progress: every count adds up, and every line reaches stderr whole, once. The end of the run is
     reached twice, as on a signal that arrives as the walk ends.
     */
    func testReporterCountsAndDiagnosticsFromConcurrentThreads() throws {
        let hashers = 8
        let files = 100
        var counts = (files: 0, errors: 0)
        let lines = try self.piped(STDERR_FILENO) {
            let reporter = Reporter(console: Console())
            let hashing = self.start(hashers) { number in
                for file in 0 ..< files {
                    let path = "/\(number)/\(file)"
                    reporter.fileProcessed()
                    reporter.emit(reporter.report(path: path, message: "failed"))
                    reporter.emit(reporter.warn(path: path, message: "warned"))
                    reporter.emit(reporter.inform(path: path, message: "informed"))
                    if file % 50 == 0 {
                        reporter.progress()
                    }
                }
            }
            let watching = self.start(1) { _ in
                while hashing.wait(timeout: .now()) == .timedOut {
                    // Each thread counts a file before it reports it.
                    XCTAssertLessThanOrEqual(reporter.errorCount, reporter.fileCount)
                    usleep(100)
                }
            }
            self.finish(hashing)
            self.finish(watching)
            self.run(2) { _ in
                reporter.end("Done")
            }
            counts = (reporter.fileCount, reporter.errorCount)
        }
        XCTAssertEqual(counts.files, hashers * files)
        XCTAssertEqual(counts.errors, hashers * files)

        // Under Xcode the unified log is copied to stderr too (OS_ACTIVITY_DT_MODE): only fashion's own lines count.
        var expected: Set<String> = []
        for number in 0 ..< hashers {
            for file in 0 ..< files {
                for message in ["failed", "warned", "informed"] {
                    expected.insert("fashion: /\(number)/\(file): \(message)")
                }
            }
        }
        let diagnostics = lines.filter { $0.hasPrefix("fashion: /") }
        XCTAssertEqual(diagnostics.count, expected.count)
        XCTAssertEqual(Set(diagnostics), expected)
        let progress = lines.filter { $0.hasPrefix("fashion: ") && !$0.hasPrefix("fashion: /") }
        XCTAssertEqual(progress.count, hashers * 2)
        for line in progress {
            XCTAssertNotNil(line.wholeMatch(of: /fashion: \d+ files? with \d+ errors? in .+/), line)
        }
    }

    // MARK: - Handoff

    /**
     The walker fills the queue, then waits: with nobody taking yet, it gets exactly `capacity` paths ahead. Once
     the hashers take, slowly, every path reaches one of them, once, in walk order for each.
     */
    func testHandoffHoldsFastWalkerToItsCapacity() {
        let capacity = 4
        let paths = 100
        let hashers = 2
        let handoff = Handoff(capacity: capacity)
        let handed = OSAllocatedUnfairLock(initialState: 0)
        let walking = self.start(1) { _ in
            for index in 0 ..< paths {
                handoff.put(index: index, path: "/\(index)")
                handed.withLock { $0 += 1 }
            }
            handoff.close()
        }
        let deadline = Date().addingTimeInterval(5)
        while handed.withLock({ $0 }) < capacity, Date() < deadline {
            usleep(1000)
        }
        usleep(200_000)
        XCTAssertEqual(handed.withLock { $0 }, capacity, "the walker ran ahead of the room it has")

        let taken = OSAllocatedUnfairLock(initialState: [[Int]](repeating: [], count: hashers))
        let hashing = self.start(hashers) { number in
            while let item = handoff.take() {
                XCTAssertEqual(item.path, "/\(item.index)")
                usleep(1000)
                taken.withLock { $0[number].append(item.index) }
            }
        }
        self.finish(walking)
        self.finish(hashing)
        let lists = taken.withLock { $0 }
        for list in lists {
            XCTAssertEqual(list, list.sorted())
        }
        XCTAssertEqual(lists.flatMap(\.self).sorted(), Array(0 ..< paths))
    }

    /**
     Hashers outnumber what a slow walker delivers: each path wakes one of them, and closing the handoff wakes every
     one of them a last time, so none is left waiting.
     */
    func testHandoffWakesIdleHashersForEachPathOfSlowWalker() {
        let hashers = 4
        let paths = 50
        let handoff = Handoff(capacity: 64)
        let taken = OSAllocatedUnfairLock(initialState: [[Int]](repeating: [], count: hashers))
        let hashing = self.start(hashers) { number in
            while let item = handoff.take() {
                XCTAssertEqual(item.path, "/\(item.index)")
                taken.withLock { $0[number].append(item.index) }
            }
        }
        // At the hashers' QoS, like the walking thread of a run: a hasher waiting on a lower thread is a priority
        // inversion, which Xcode's Thread Performance Checker reports.
        let walking = self.start(1) { _ in
            for index in 0 ..< paths {
                usleep(500)
                handoff.put(index: index, path: "/\(index)")
            }
            handoff.close()
        }
        self.finish(walking)
        self.finish(hashing)
        let lists = taken.withLock { $0 }
        for list in lists {
            XCTAssertEqual(list, list.sorted())
        }
        XCTAssertEqual(lists.flatMap(\.self).sorted(), Array(0 ..< paths))
    }

    // MARK: - Console

    /**
     Off a terminal Console takes no lock: a line is one write, so lines up to `PIPE_BUF` stay whole on their own, on
     either stream, from however many threads. Longer ones rely on their caller's lock (see the Output tests).
     */
    func testConsoleLinesFromConcurrentThreadsStayWhole() throws {
        let threads = 8
        let rounds = 200
        let text = String(repeating: "x", count: 400)
        var errors: [String] = []
        let lines = try self.piped(STDOUT_FILENO) {
            errors = try self.piped(STDERR_FILENO) {
                let console = Console()
                self.run(threads) { number in
                    for round in 0 ..< rounds {
                        do {
                            try console.out([Line(text: "\(number).\(round) \(text)")])
                        } catch {
                            XCTFail("stdout: \(error)")
                        }
                        console.err("\(number).\(round) \(text)", tint: .error)
                    }
                }
            }
        }
        let expected = Set((0 ..< threads).flatMap { number in (0 ..< rounds).map { "\(number).\($0) \(text)" } })
        XCTAssertEqual(lines.count, expected.count)
        XCTAssertEqual(Set(lines), expected)
        XCTAssertEqual(errors.count, expected.count)
        XCTAssertEqual(Set(errors), expected)
    }

    // MARK: - Scan

    /**
     The run end to end in this process, walker to Output, where the sanitizer sees it when the tests are built
     with one: files of two sizes finish out of order on every CPU, and --sort prints what one job does.
     */
    func testScanPrintsTheSameOnEveryCPU() throws {
        let directory = FileManager.default.temporaryDirectory / "fashion-runner-scan-\(UUID())"
        try FileManager.default.createDirectory(at: directory / "sub", withIntermediateDirectories: true)
        defer {
            try? FileManager.default.removeItem(at: directory)
        }
        for index in 0 ..< 300 {
            let size = index % 25 == 0 ? 1 << 20 : 1
            let name = index % 3 == 0 ? "sub/\(index)" : "f\(index)"
            try Data(repeating: UInt8(index % 256), count: size).write(to: directory / name)
        }

        func scan(_ arguments: [String]) throws -> (status: Int32, lines: [String]) {
            // On a thread of its own: scan() raises its thread's QoS to the hash threads', as the command line's main
            // thread allows; the test runner's main thread keeps its own.
            let status = OSAllocatedUnfairLock<Int32>(initialState: -1)
            let arguments = [directory.path] + arguments
            let lines = try self.piped(STDOUT_FILENO) {
                self.run(1) { _ in
                    do {
                        let code = try Hasher.parse(arguments).scan()
                        status.withLock { $0 = code }
                    } catch {
                        XCTFail("\(error)")
                    }
                }
            }
            return (status.withLock { $0 }, lines)
        }

        let one = try scan(["--sort", "-j", "1"])
        XCTAssertEqual(one.status, 0)
        XCTAssertEqual(one.lines.count, 300)
        let paths = one.lines.map { String($0.split(separator: "  ", maxSplits: 1)[1]) }
        XCTAssertEqual(paths, naturallySorted(paths))
        let all = try scan(["--sort", "-J"])
        XCTAssertEqual(all.status, 0)
        XCTAssertEqual(all.lines, one.lines)
        // Unsorted, the same lines in the order the files finished.
        let unsorted = try scan(["-J"])
        XCTAssertEqual(unsorted.status, 0)
        XCTAssertEqual(unsorted.lines.sorted(), one.lines.sorted())
    }
}
