// Secret scanning (#596): the CI job's structure, the scanner pin, the config and its allowlist,
// the project's own rules, and the ignore rules that keep generated secrets out of git and the
// image build context. What the scan step and the local hook DO is tested by executing them in
// secret-scan-run.test.mjs. Every fixture is built from pieces at run time, so this file
// contains no string that a scanner (or GitHub's own scanning) would take for a credential.
import assert from "node:assert/strict";
import { spawnSync } from "../process.mjs";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { readLocalFromRepo, root, stepsOf } from "./lib.mjs";
import { CONFIG_FILE, FETCH, SCAN_DIR, SKIPPED_AWS, awsReported, commitAll, copy, copyHistory, entropy, fakes, git, gitEnv, installStep, jobOf, pinOf, readConfig, scanStep } from "./secret-scan-lib.mjs";

// ---- secret-scan-dir.py (#944) ----

test("secret-scan-dir.py cuts every file into pieces gitleaks reads whole, and every short run lies whole in one", () => {
  // The pinned gitleaks reads a file in one part only up to 100,000 bytes. Every run of up to
  // OVERLAP bytes (a secret, on one line or several) must lie whole in some piece, for long
  // lines (cut mid-line), short lines, a mix and a file of one byte past a piece.
  const program = `
import importlib.util, random, sys
spec = importlib.util.spec_from_file_location("sd", sys.argv[1]); sd = importlib.util.module_from_spec(spec); spec.loader.exec_module(sd)
# A piece and its GIF line are read in one part (gitleaks reads its first 100,000 bytes
# whole); a piece moves on by at least 8 KiB.
assert sd.PIECE + len(sd.PREFIX) < 100_000 and sd.WHOLE + len(sd.PREFIX) == 100_000 and 16 * 1024 <= sd.OVERLAP <= sd.PIECE // 2 - 8 * 1024, (sd.PIECE, sd.OVERLAP)
random.seed(944)
def text(kind, size):
    if kind == "one line": return b"x" * size
    if kind == "short lines": return b"".join(b"%07d\\n" % i for i in range(size // 8))
    out = bytearray()
    while len(out) < size:
        out += b"y" * random.choice((3, 80, 900, 20_000, 70_000)) + b"\\n"
    return bytes(out[:size])
for kind in ("one line", "short lines", "mixed"):
    for size in (1, sd.PIECE, sd.WHOLE, sd.WHOLE + 1, 125_000, 400_000, 1_000_003):
        data = text(kind, size)
        parts = sd.pieces(data)
        assert min(s for s, e in parts) == 0 and max(e for s, e in parts) == len(data), (kind, size)
        # A file that fits in the scanner's first read is one piece, read whole.
        assert (parts == [(0, len(data))]) == (len(data) <= sd.WHOLE), (kind, size)
        assert all(0 <= e - s <= sd.PIECE for s, e in parts) or len(data) <= sd.WHOLE, (kind, size)
        # Each piece moves on by at least 8 KiB (a hex piece may be added beside one).
        assert len(parts) <= 2 * (len(data) // (8 * 1024) + 1), (kind, size, len(parts))
        # Every run of OVERLAP bytes: a piece holds it whole.
        for start in range(0, max(1, len(data) - sd.OVERLAP + 1), 997):
            end = min(len(data), start + sd.OVERLAP)
            assert any(s <= start and end <= e for s, e in parts), (kind, size, start)
# A cut inside a base64 or hex run (a start, or an end mid-line) is a multiple of 4 bytes
# from the run's start, whatever separates the run (= included).
for sep in (b";", b"=", b": ", b" ", b"\\"", b","):
    for shift in range(4):
        data = b"k" * shift + sep + bytes(random.choice(b"ABCDEFghij0123+/") for _ in range(300_000)) + sep + b"tail"
        parts = sd.pieces(data)
        def run_start(at, table):
            return max(i for i in range(at, -1, -1) if i == 0 or not table[data[i - 1]]) if at else 0
        def aligned(at):
            # For base64 (4 from its run's start), or a second cut for hex (2 from its run's).
            return (at - run_start(at, sd.RUN)) % 4 == 0 or (at - run_start(at, sd.HEX)) % 2 == 0
        for s, e in parts:
            assert aligned(s), (sep, shift, s)
            if e != len(data) and data[e - 1:e] != b"\\n":
                assert aligned(e), (sep, shift, e)
# A hex run, also one that starts inside a base64 run (\`k<hex>\`): every run of OVERLAP
# bytes of it lies in a piece that starts and ends an even number of bytes from its start,
# so the scanner decodes it there.
for shift in range(4):
    for prefix in (b"k" * shift, b"k" * shift + b";", b"'" + b"k" * shift):
        hs = len(prefix)
        data = prefix + bytes(random.choice(b"0123456789abcdef") for _ in range(300_000)) + b"\\n"
        parts = sd.pieces(data)
        for start in range(hs, len(data) - sd.OVERLAP, 997):
            end = start + sd.OVERLAP
            assert any(s <= start and end <= e and (s <= hs or (s - hs) % 2 == 0) and (e == len(data) or (e - hs) % 2 == 0)
                       for s, e in parts), (prefix, start)
# A piece's first line is the original line it starts on.
data = b"".join(b"line %d\\n" % i for i in range(1, 40_001))
copies = sd.Copies("/nonexistent", "x", 0, set())
scratch = __import__("tempfile").mkdtemp()
copies.root = lambda k: f"{scratch}/{k}"
copies.add("f.txt", "f.txt", data)
__import__("shutil").rmtree(scratch)
for k, files in enumerate(copies.passes):
    shown, first, offset = files["f.txt"]
    start = sd.pieces(data)[k][0]
    assert first == data.count(b"\\n", 0, start) + 1
print("ok", len(copies.passes))
`;
  const r = spawnSync("python3", ["-I", "-c", program, join(root, SCAN_DIR)], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^ok \d+/);
});

test("secret-scan-dir.py never names a copy like an archive, and refuses what it cannot open", () => {
  const program = `
import importlib.util, io, os, sys, tempfile, zipfile
spec = importlib.util.spec_from_file_location("sd", sys.argv[1]); sd = importlib.util.module_from_spec(spec); spec.loader.exec_module(sd)
import zlib
work = tempfile.mkdtemp()
c = sd.Copies(work, "x", 2, {"notes.gz.txt", "pack.zip", "data.zz"})
c.add("notes.gz.txt", "notes.gz.txt", b"a\\n")
inner = io.BytesIO()
with zipfile.ZipFile(inner, "w") as z:
    z.writestr("deep.zip.txt", "b\\n")
    z.writestr("wide.txt", "\\ufeffc\\n".encode("utf-16-le"))
c.add("pack.zip", "pack.zip", inner.getvalue())
c.add("data.zz", "data.zz", zlib.compress(b"d\\n"))
# A real file at a generated name is a different copy from the member it would collide with.
c.add(f"{c.generated_dir}-x/1", f"{c.generated_dir}-x/1", b"e\\n")
names = [p for p in c.passes[0]]
assert all(not sd.hidden_by_name(os.path.basename(p)) for p in names), names
# Every input and member; archives also as their own bytes; the UTF-16 member decoded,
# without its NULs and as its bytes; generated copies keep the input's own name.
shown = [v[0] for v in c.passes[0].values()]
assert set(shown) == {"notes.gz.txt", "pack.zip", "pack.zip!deep.zip.txt", "pack.zip!wide.txt", "data.zz", "data.zz!data", f"{c.generated_dir}-x/1"}, shown
# Three copies of the UTF-16 member, each also under a bare number.
assert shown.count("pack.zip!wide.txt") == 6, shown
assert sum(p.endswith("-bare") for p in names) == sum(not p.endswith("-bare") and p.startswith(c.generated_dir + "/") for p in names), "a bare copy beside every generated one"
assert any(p.endswith("/notes_gz.txt") for p in names) and any(p.endswith("/pack_zip/deep_zip.txt") for p in names), names
texts = {open(os.path.join(c.root(0), p), "rb").read() for p in names}
assert all(t.startswith(sd.PREFIX) for t in texts)
for text in (b"a\\n", b"b\\n", b"c\\n", b"d\\n", b"e\\n"):
    assert sd.PREFIX + text in texts, text
# A file named with a compressed format this script does not read is refused whatever its
# content (brotli has no signature; a stream can look like text or an image).
for name, data in (("a.br", bytes(range(256)) * 4), ("notes.br.txt", b"text\\n"), ("logo.brand.png", b"\\x89PNG\\r\\n\\x1a\\n" + bytes(256)),
                   ("x.zst", b"P*M\\x18" + b"text\\n"), ("e.lz", b"lzip-named text\\n"), ("a.lzma", b"text\\n"), ("m.mz", b"text\\n")):
    try:
        sd.Copies(work, "w", 2, set()).add(name, name, data)
        raise AssertionError(name)
    except sd.Unsafe as error:
        assert "named like a compressed format" in str(error), (name, error)
d = sd.Copies(work, "v", 2, set())
d.add("formula.txt", "formula.txt", b"x^2\\n")  # a zlib header, but text
d.add("mixed.txt", "mixed.txt", "\\ufeffwide\\n".encode("utf-16-le") + b"narrow\\n")
d.add("n.z\\u0130p.txt", "n.z\\u0130p.txt", b"dotted capital\\n")
shown = {v[0] for v in d.passes[0].values()}
assert shown == {"formula.txt", "mixed.txt", "n.z\\u0130p.txt"}, shown
assert [p for p, v in d.passes[0].items() if v[0] == "formula.txt"] == ["formula.txt"], "text is not taken for zlib (gitleaks reads zlib only named .zz)"
assert all(p.startswith(d.generated_dir) and not sd.hidden_by_name(os.path.basename(p)) for p, v in d.passes[0].items() if v[0] == "n.z\\u0130p.txt")
copies = [open(os.path.join(d.root(0), p), "rb").read() for p, v in d.passes[0].items() if v[0] == "mixed.txt"]
assert any(b"wide" in c and b"narrow" not in c for c in copies), "UTF-16 decoded"
assert any(b"wide\\nnarrow" in c.replace(b"\\xef\\xbb\\xbf", b"").replace(b"\\xff\\xfe", b"") for c in copies), "without its NULs, the ASCII after it"
for name, data in (("huge.txt", b"y" * (sd.MAX_PIECES + 1) * sd.PIECE),):
    try:
        sd.Copies(work, "u", 2, set()).add(name, name, data)
        raise AssertionError(name)
    except sd.Unsafe:
        pass
# A zip found only by its directory at the end: once it opens, a member that cannot be
# read is refused.
member = io.BytesIO()
with zipfile.ZipFile(member, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("good.txt", "fine\\n" * 50)
    z.writestr("bad.txt", "broken\\n" * 50)
raw = bytearray(member.getvalue())
at = raw.index(b"bad.txt") + len(b"bad.txt") + 5
raw[at] ^= 0xFF
broken_pyz = b"#!/usr/bin/env python3\\n" + bytes(raw)
# Tars read as Go's reader reads them, where Python's tarfile reads them differently: a size
# field that starts with a NUL, a block after the members that is not a header, a member of
# type X, a global pax size, a trailing slash from a pax path, a V7 tar named with ".tar"
# inside its name, a tar cut inside a member.
def tar_of(*members):
    out = io.BytesIO()
    with __import__("tarfile").open(fileobj=out, mode="w", format=__import__("tarfile").USTAR_FORMAT) as t:
        for name, body in members:
            info = __import__("tarfile").TarInfo(name); info.size = len(body); t.addfile(info, io.BytesIO(body))
    return out.getvalue()
nul_size = bytearray(tar_of(("a.txt", b"hidden after a NUL\\n".ljust(512, b"."))))
nul_size[124:136] = b"\\0" + b"%011o" % 512
nul_size[148:156] = b"        "
nul_size[148:156] = b"%06o\\0 " % sum(nul_size[:512])
stopped = tar_of(("a.txt", b"first\\n"))
stopped = stopped[:1024] + b"not a header".ljust(512, b"!") + stopped[1024:]
# A member of type X (Go: a file; Python: Solaris pax metadata, empty when its data starts
# with a NUL) holding a zip, then an ordinary member.
inner_zip = io.BytesIO()
with zipfile.ZipFile(inner_zip, "w") as z:
    z.writestr("k.txt", "inside\\n")
x_member = b"\\0" + inner_zip.getvalue()
def header(name, size, kind):
    info = __import__("tarfile").TarInfo(name); info.size = size; info.type = kind
    return info.tobuf(__import__("tarfile").USTAR_FORMAT)
pad = lambda b: b + bytes(-len(b) % 512)
x_typed = header("inner.zip", len(x_member), b"X") + pad(x_member) + header("other.txt", 6, b"0") + pad(b"hello\\n") + bytes(1024)
def v7_header(name, size):
    block = bytearray(512)
    block[:len(name)] = name
    for at, value in ((100, b"0000644\\0"), (108, b"0000000\\0"), (116, b"0000000\\0"), (124, b"%011o\\0" % size), (136, b"%011o\\0" % 0)):
        block[at:at + len(value)] = value
    block[148:156], block[156] = b" " * 8, ord("0")
    block[148:156] = b"%06o\\0 " % sum(block)
    return bytes(block)
tarfile_ = __import__("tarfile")
global_size = io.BytesIO()
with tarfile_.open(fileobj=global_size, mode="w", format=tarfile_.PAX_FORMAT, pax_headers={"size": "0"}) as t:
    info = tarfile_.TarInfo("s.txt"); info.size = 17; t.addfile(info, io.BytesIO(b"global said zero\\n"))
def pax_entry(name, kind, records, body):
    info = tarfile_.TarInfo(name); info.type = kind; info.size = len(body); info.pax_headers = records
    return info.tobuf(tarfile_.PAX_FORMAT) + pad(body)
inner = b"after a directory\\n"
pax_slash = pax_entry("x", tarfile_.AREGTYPE, {"path": "d/"}, v7_header(b"s.txt", len(inner)) + pad(inner)) + bytes(1024)
sparse = pax_entry("sp.txt", tarfile_.REGTYPE, {"GNU.sparse.realsize": "0"}, b"sparse\\n") + bytes(1024)
v7_tar = v7_header(b"in.txt", 7) + pad(b"old v7\\n") + bytes(1024)
# Two tars in one stream: both readers stop at the first one's end, so this is read.
both = sd.Copies(work, "q", 2, set())
both.add("two.tar", "two.tar", tar_of(("a.txt", b"first\\n")) + tar_of(("b.txt", b"second\\n")))
# A tar cut inside a member; a compressed file named .tar (never decompressed by tarfile);
# zlib that breaks or is cut short.
cut_tar = tar_of(("a.txt", b"x" * 2000))[:1200]
broken_zz = bytearray(zlib.compress(b"broken " * 500))
broken_zz[len(broken_zz) // 2] ^= 0xFF
# A format this script does not read, or a file named as an archive that does not open:
# refused. Only a signature, without the name (text after "PK"), is read as it is.
for name, data in (("f", b"7z\\xbc\\xaf\\x27\\x1c rest"), ("f.zip", b"PK\\x03\\x04 not a zip"), ("f", b"PK\\x03\\x04 not a zip"),
                   ("g.tar", b"not a tar"), ("h.dat", __import__("gzip").compress(b"x") + b"junk"), ("t.pyz", broken_pyz),
                   ("sp.tar", sparse), ("g2.tar", __import__("bz2").compress(b"") + __import__("bz2").compress(tar_of(("a.txt", b"x\\n")))),
                   ("broken.zz", bytes(broken_zz)), ("cut.zz", zlib.compress(os.urandom(3000))[:1000]), ("o.zz", b"x^2\\n")):
    try:
        sd.Copies(work, "y", 2, set()).add(name, name, data)
    except sd.Unsafe:
        continue
    raise AssertionError(name)
plain = sd.Copies(work, "t", 2, set())
plain.add("u.txt", "u.txt", b"x" * 257 + b"ustar text\\n")
assert {v[0] for v in plain.passes[0].values()} == {"u.txt"}
# A zlib stream is read whole, whatever follows it (gitleaks reads no more), and as its own
# bytes; a tar member of a type Python does not know is read too.
z = sd.Copies(work, "s", 2, set())
z.add("trail.zz", "trail.zz", zlib.compress(b"inflated\\n") + b"more")
tar = io.BytesIO()
with __import__("tarfile").open(fileobj=tar, mode="w") as t:
    info = __import__("tarfile").TarInfo("odd.txt"); info.type = b"Z"; info.size = 12
    t.addfile(info, io.BytesIO(b"typed oddly\\n"))
z.add("odd.tar", "odd.tar", tar.getvalue())
for name, data in (("n.tar", bytes(nul_size)), ("s.tar", stopped), ("x.tar", x_typed), ("c.dat", cut_tar), ("gs.tar", global_size.getvalue()),
                   ("ps.tar", pax_slash), ("a.tar.txt", v7_tar), ("a.zz.txt", zlib.compress(b"zz inside\\n"))):
    z.add(name, name, data)
texts = {v[0]: open(os.path.join(z.root(0), p), "rb").read()[len(sd.PREFIX):] for p, v in z.passes[0].items()}
assert texts["trail.zz!trail"] == b"inflated\\n", texts.keys()
assert texts["odd.tar!odd.txt"] == b"typed oddly\\n"
assert texts["n.tar!a.txt"].startswith(b"hidden after a NUL") and texts["s.tar!a.txt"] == b"first\\n", texts.keys()
assert texts["x.tar!inner.zip!k.txt"] == b"inside\\n" and texts["x.tar!other.txt"] == b"hello\\n", texts.keys()
assert texts["c.dat!a.txt"] == b"x" * (1200 - 512), "a member cut short, as far as it goes"
assert texts["gs.tar!s.txt"] == b"global said zero\\n" and texts["ps.tar!s.txt"] == inner, texts.keys()
assert texts["a.tar.txt!in.txt"] == b"old v7\\n" and texts["a.zz.txt!a.zz.txt"] == b"zz inside\\n", texts.keys()
# More copies than MAX_COPIES: refused.
sd.MAX_COPIES, many = 5, sd.Copies(work, "r", 2, set())
try:
    for i in range(6):
        many.add(f"{i}.txt", f"{i}.txt", b"x\\n")
    raise AssertionError("copies")
except sd.Unsafe:
    pass
# Three levels of archives with --max-archive-depth 2 is refused, not skipped.
level = b"z\\n"
for name in ("a.txt", "b.zip", "c.zip"):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z: z.writestr(name, level)
    level = out.getvalue()
try:
    sd.Copies(work, "z", 2, set()).add("d.zip", "d.zip", level)
    raise AssertionError("three levels")
except sd.Unsafe:
    pass
__import__("shutil").rmtree(work)
print("ok")
`;
  const r = spawnSync("python3", ["-I", "-c", program, join(root, SCAN_DIR)], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
});

test("secret-scan-dir.py refuses option forms it does not read, keeps the passes of a '..' target apart, and fails on an unreadable directory", () => {
  const dir = mkdtempSync(join(tmpdir(), "secret-scan-dir-args-"));
  try {
    mkdirSync(join(dir, "in", "sub"), { recursive: true });
    writeFileSync(join(dir, "in", "a.txt"), "y\n".repeat(60_000)); // two pieces, two passes
    writeFileSync(join(dir, "report.tmpl"), "{{ range . }}finding rule={{ .RuleID }} file={{ .File }} line={{ .StartLine }} commit={{ .Commit }}\n{{ end }}\n");
    const stub = join(dir, "stub");
    writeFileSync(stub, `#!/usr/bin/env python3\nimport sys\nopen(sys.argv[sys.argv.index("--report-path") + 1], "w").write("[]")\nopen(${JSON.stringify(join(dir, "targets"))}, "a").write(sys.argv[-1] + "\\n")\n`);
    chmodSync(stub, 0o700);
    const run = (target, ...extra) => spawnSync("python3", ["-I", join(root, SCAN_DIR), stub, ...extra, "--report-format", "template", "--report-template", join(dir, "report.tmpl"), "--report-path", "-", target], { cwd: join(dir, "in", "sub"), encoding: "utf8" });
    for (const extra of [["--max-archive-depth=2"], ["--config=x.toml"], ["-c", "x.toml"]]) assert.equal(run("..", ...extra).status, 2, extra.join(" "));
    assert.equal(run("..").status, 0);
    const targets = readFileSync(join(dir, "targets"), "utf8").trim().split("\n");
    assert.equal(new Set(targets).size, 2, "one directory per pass");
    if (process.getuid?.() !== 0) {
      mkdirSync(join(dir, "in", "locked"));
      chmodSync(join(dir, "in", "locked"), 0);
      const r = run("..");
      chmodSync(join(dir, "in", "locked"), 0o700);
      assert.equal(r.status, 3, r.stderr);
      assert.match(r.stderr, /locked: cannot be read/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("secret-scan-dir.py fails when a pass's scanner exits wrongly or writes no valid report", () => {
  const dir = mkdtempSync(join(tmpdir(), "secret-scan-dir-report-"));
  try {
    mkdirSync(join(dir, "in"));
    writeFileSync(join(dir, "in", "a.txt"), "x\n");
    writeFileSync(join(dir, "report.tmpl"), "{{ range . }}finding rule={{ .RuleID }} file={{ .File }} line={{ .StartLine }} commit={{ .Commit }}\n{{ end }}\n");
    const outcomes = {
      "no report": "sys.exit(0)",
      "invalid JSON": "open(out, 'w').write('{'); sys.exit(0)",
      "an object, not a list": "open(out, 'w').write('{}'); sys.exit(0)",
      "a finding without its fields": "open(out, 'w').write('[{\"RuleID\": \"r\"}]'); sys.exit(1)",
      "exit 1 and no finding": "open(out, 'w').write('[]'); sys.exit(1)",
      "exit 0 and a finding": "open(out, 'w').write('[{\"RuleID\": \"r\", \"File\": \"a.txt\", \"StartLine\": 2}]'); sys.exit(0)",
      "another exit status": "open(out, 'w').write('[]'); sys.exit(2)",
      "an error in its log": "open(out, 'w').write('[]'); sys.stderr.write('10:00PM ERR could not read file\\n'); sys.exit(0)",
      "a file it was not given": "open(out, 'w').write('[{\"RuleID\": \"r\", \"File\": \"/elsewhere/a.txt\", \"StartLine\": 1}]'); sys.exit(1)",
    };
    for (const [label, body] of Object.entries(outcomes)) {
      const stub = join(dir, "stub");
      writeFileSync(stub, `#!/usr/bin/env python3\nimport sys\nout = sys.argv[sys.argv.index("--report-path") + 1]\n${body}\n`);
      chmodSync(stub, 0o700);
      const r = spawnSync("python3", ["-I", join(root, SCAN_DIR), stub, "--report-format", "template", "--report-template", join(dir, "report.tmpl"), "--report-path", "-", join(dir, "in")], { encoding: "utf8" });
      assert.equal(r.status, 2, `${label}: ${r.stderr}`);
    }
    // A rule on the path alone reports line 0: a finding, printed as such.
    const stub = join(dir, "stub");
    writeFileSync(stub, `#!/usr/bin/env python3\nimport json, os, sys\nout = sys.argv[sys.argv.index("--report-path") + 1]\nopen(out, "w").write(json.dumps([{"RuleID": "pkcs12-file", "File": os.path.join(sys.argv[-1], "a.txt"), "StartLine": 0}]))\nsys.exit(1)\n`);
    const r = spawnSync("python3", ["-I", join(root, SCAN_DIR), stub, "--report-format", "template", "--report-template", join(dir, "report.tmpl"), "--report-path", "-", join(dir, "in")], { encoding: "utf8" });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stdout, /^finding rule=pkcs12-file file=\S+\/in\/a\.txt line=0 commit=$/m);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---- the CI job ----

const EXPECTED_ENV = {
  EVENT_NAME: "${{ github.event_name }}",
  BASE_SHA: "${{ github.event.pull_request.base.sha }}",
  HEAD_SHA: "${{ github.event.pull_request.head.sha }}",
  BEFORE_SHA: "${{ github.event.before }}",
  AFTER_SHA: "${{ github.sha }}",
};
const COMMON = 'common=(--redact --no-banner --no-color --ignore-gitleaks-allow --max-archive-depth 2 --log-level info --report-format template --report-template "${work}/report.tmpl" --report-path -)';
// Every line that runs gitleaks on a repository or a directory, exactly. The first three are
// the canaries, with this checkout's config; the last three run once per config (this
// checkout's and the base's), and the last of them is the scan of the checked-out tree.
// Directory scans go through secret-scan-dir.py, which hands gitleaks copies cut into
// pieces it reads whole (#944); gitleaks dir is never run on a directory directly.
const CALLS = [
  'if report="$(python3 -I "${scandir}" gitleaks "${common[@]}" --config .gitleaks.toml "${work}/dir-canary" 2>/dev/null)"; then',
  'if report="$(gitleaks git "${common[@]}" --config .gitleaks.toml --log-opts="-m --text HEAD" "${work}/git-canary" 2>/dev/null)"; then',
  'if report="$(python3 -I "${scandir}" gitleaks "${common[@]}" --config .gitleaks.toml "${work}/extras-canary" 2>/dev/null)"; then',
  'gitleaks git "${common[@]}" --config "${config}" --log-opts="-m --text ${range}" . 2>"${work}/gitleaks.log" || status=$?',
  'python3 -I "${scandir}" gitleaks "${common[@]}" --config "${config}" "${work}/extras"',
  'python3 -I "${scandir}" gitleaks "${common[@]}" --config "${config}" .',
];
// The lines that decide the configs and the scheduled range, exactly: the base's own config is
// read from its git objects (nothing from the change runs), and every real scan loops over them.
const CONFIG_LINES = [
  'base="${BASE_SHA}"',
  'if is_commit "${BEFORE_SHA}"; then range="${BEFORE_SHA}..${AFTER_SHA}"; base="${BEFORE_SHA}"; else range="${AFTER_SHA}"; fi',
  'configs=(.gitleaks.toml)',
  'elif git cat-file -e "${base}:.gitleaks.toml" 2>/dev/null; then',
  'git cat-file blob "${base}:.gitleaks.toml" > "${work}/base-config.toml"',
  'configs+=("${work}/base-config.toml")',
  'for config in "${configs[@]}"; do',
  'schedule|workflow_dispatch)',
  'main="$(git rev-parse --verify --quiet \'refs/remotes/origin/main^{commit}\')" || { echo "origin/main is not in this checkout" >&2; exit 1; }',
  'range="${main} --tags"',
  'read -r -a revs <<<"${range}"',
  'tags=(--tag-messages)',
  'extras="${PWD}/.github/scripts/secret-scan-extras.py"',
  'scandir="${PWD}/.github/scripts/secret-scan-dir.py"',
  'grep -q "finding rule=aws-access-token file=${work}/dir-canary/long.txt line=4630 " <<<"${report}" || { echo "canary (dir): the key across a read boundary was not found at its line, so the directory scan is not cut safely" >&2; exit 1; }',
  'python3 -I "${extras}" "${work}/extras" "${tags[@]}" "${revs[@]}"',
  'if grep -Eq \'(^| )(ERR|FTL) \' "${work}/gitleaks.log"; then echo "gitleaks reported an error reading the history" >&2; exit 1; fi',
];

function scriptViolations(run) {
  const out = [];
  const bad = (cond, message) => { if (cond) out.push(message); };
  const lines = run.split("\n").map(l => l.trim()).filter(l => l && !l.startsWith("#"));
  bad(lines[0] !== "set -euo pipefail", "the script must start with set -euo pipefail");
  bad(lines[1] !== 'echo "::stop-commands::$(cat /proc/sys/kernel/random/uuid)"', "workflow commands are switched off before anything prints a file name");
  bad(lines.filter(l => l.includes("::stop-commands::")).length !== 1 || /::[0-9a-f-]{36}::|\$\{?stop/.test(run), "workflow commands stay off for the whole step");
  bad(/set \+[eo]|set \+o errexit|\|\|\s*(true|:)(\s|$)|;\s*true(\s|$)|\btrap\b.*\bERR\b/.test(run), "nothing may switch off errexit or swallow a failure");
  bad(JSON.stringify(lines.filter(l => l.startsWith("common="))) !== JSON.stringify([COMMON]), "common must be exactly the reviewed option list");
  bad((run.match(/--config/g) ?? []).length !== CALLS.length, "--config appears only in the reviewed gitleaks calls");
  const calls = lines.filter(l => /(^|[\s(])(gitleaks (git|dir)\b|python3 -I "\$\{scandir\}")/.test(l));
  bad(lines.some(l => /(^|[\s(])gitleaks dir\b/.test(l)), "a directory is scanned only through secret-scan-dir.py, never by gitleaks dir directly");
  bad(JSON.stringify(calls) !== JSON.stringify(CALLS), `every gitleaks call must be exactly one of the reviewed forms, got ${JSON.stringify(calls)}`);
  bad(lines.some(l => /(^|[\s(])gitleaks\s+(?!git |dir )[a-z]/.test(l) && !/echo "/.test(l)), "no other gitleaks command");
  bad(JSON.stringify(lines.slice(-2)) !== JSON.stringify([CALLS[5], "done"]), "the last command must be the scan of the whole checked-out tree, the end of the config loop");
  for (const line of CONFIG_LINES) bad(!lines.includes(line), `the step must keep: ${line}`);
  bad(lines.filter(l => /^configs\+?=/.test(l)).length !== 2, "configs is set once and extended once, with the base's config only");
  bad(/(^|[\s;])(BASE_SHA|HEAD_SHA|BEFORE_SHA|AFTER_SHA|EVENT_NAME)=/.test(run), "the event values must not be reassigned in the script");
  bad(/--first-parent|--exit-code|--baseline|-b\s|--no-git|--max-target|--enable-rule|--redact=|--verbose|\s-v\s|--gitleaks-ignore-path|-i\s|--max-decode|--diagnostics|--max-archive-depth [01]\b/.test(run), "an option that narrows or weakens the scan");
  bad(!lines.includes('echo "scanning ${commits} commits of ${range}"'), "the scan must say what it scans");
  return out;
}

// Everything the job must keep.
function jobViolations(data) {
  const job = jobOf(data);
  if (!job) return ["ci.yml has no secret-scan job"];
  const out = [];
  const bad = (cond, message) => { if (cond) out.push(message); };
  bad(JSON.stringify(job.permissions) !== JSON.stringify({ contents: "read" }), "the job must set exactly permissions: contents: read");
  bad(job.if !== undefined || job["continue-on-error"] !== undefined || job.defaults !== undefined || job.container !== undefined || job.services !== undefined || job.needs !== undefined || job.strategy !== undefined, "the job must always run as written (no if, continue-on-error, defaults, container, services, needs or strategy)");
  bad(!(Number(job["timeout-minutes"]) >= 5 && Number(job["timeout-minutes"]) <= 60), "timeout-minutes must be between 5 and 60 (a full-history scan takes about a minute)");
  bad(JSON.stringify(job.env) !== JSON.stringify(EXPECTED_ENV), `the job env must be exactly ${JSON.stringify(EXPECTED_ENV)}`);
  const steps = stepsOf(job);
  bad(steps.length !== 3, "the job has exactly three steps: checkout, install, scan");
  for (const step of steps) {
    bad(step.if !== undefined || step["continue-on-error"] !== undefined || step.shell !== undefined || step["working-directory"] !== undefined || step.env !== undefined || step["timeout-minutes"] !== undefined, `step '${step.name ?? step.uses ?? "run"}' must always run as written, with the job env only`);
    bad(step.uses !== undefined && !/^actions\/checkout@[0-9a-f]{40}$/.test(String(step.uses)), `step uses ${step.uses}: only actions/checkout may run here`);
  }
  const checkout = steps[0];
  bad(!String(checkout?.uses ?? "").startsWith("actions/checkout@"), "the first step is actions/checkout");
  bad(JSON.stringify(checkout?.with) !== JSON.stringify({ "fetch-depth": 0, "persist-credentials": false }), "checkout takes exactly fetch-depth: 0 and persist-credentials: false (no ref, sparse-checkout, filter or fetch-tags)");
  const pin = pinOf(job);
  bad(!pin, `the scanner must be fetched by one ${FETCH} call with an exact-version gitleaks linux_x64 release URL and a 64-digit checksum`);
  bad(steps[1] !== installStep(data) || steps[2] !== scanStep(data), "the steps are install then scan, with the reviewed names");
  bad(typeof scanStep(data)?.run !== "string", "the scan step runs a script");
  out.push(...scriptViolations(scanStep(data)?.run ?? ""));
  bad(JSON.stringify(data.on?.pull_request ?? {}) !== "{}" || !data.on?.push, "pull_request is unrestricted and push is on");
  return out;
}

test("ci.yml scans every commit of a pull request and every push in a read-only job (#596)", () => {
  assert.deepEqual(jobViolations(copy()), []);
  const data = copy();
  assert.equal(data.permissions.contents, "read");
  assert.deepEqual(data.on.push.branches, ["main"]);
});

test("the scanner pin is an exact version with the checksum of the upstream checksums file (#596)", () => {
  const pin = pinOf(jobOf(copy()));
  assert.ok(pin, "the pin is readable");
  const docs = readLocalFromRepo("docs/verification.md");
  assert.ok(docs.includes(`gitleaks ${pin.version}`), "docs/verification.md names the pinned version");
  assert.ok(docs.includes(pin.sha256), "docs/verification.md records the checksum");
});

const script = d => scanStep(d).run;
const set = (d, f) => { scanStep(d).run = f(script(d)); };
const MUTATIONS = [
  ["no job", d => { delete d.jobs["secret-scan"]; }, /no secret-scan job/],
  ["write permission", d => { jobOf(d).permissions = { contents: "write" }; }, /exactly permissions: contents: read/],
  ["extra permission", d => { jobOf(d).permissions = { contents: "read", "id-token": "write" }; }, /exactly permissions/],
  ["no job permissions", d => { delete jobOf(d).permissions; }, /exactly permissions/],
  ["job skipped on pull requests", d => { jobOf(d).if = "github.event_name == 'push'"; }, /always run as written/],
  ["job allowed to fail", d => { jobOf(d)["continue-on-error"] = true; }, /always run as written/],
  ["a job dependency", d => { jobOf(d).needs = ["web"]; }, /always run as written/],
  ["step allowed to fail", d => { scanStep(d)["continue-on-error"] = true; }, /always run as written/],
  ["step skipped", d => { scanStep(d).if = "false"; }, /always run as written/],
  ["no-op step interpreter", d => { scanStep(d)["working-directory"] = "/tmp"; }, /always run as written/],
  ["step env that shadows the event values", d => { scanStep(d).env = { BASE_SHA: "x" }; }, /job env only/],
  ["timeout of one minute", d => { jobOf(d)["timeout-minutes"] = 1; }, /timeout-minutes/],
  ["no timeout", d => { delete jobOf(d)["timeout-minutes"]; }, /timeout-minutes/],
  ["shallow checkout", d => { jobOf(d).steps[0].with = { "persist-credentials": false }; }, /fetch-depth: 0/],
  ["depth one", d => { jobOf(d).steps[0].with = { "fetch-depth": 1, "persist-credentials": false }; }, /fetch-depth: 0/],
  ["persisted credentials", d => { jobOf(d).steps[0].with = { "fetch-depth": 0 }; }, /persist-credentials/],
  ["a checkout ref", d => { jobOf(d).steps[0].with.ref = "main"; }, /no ref, sparse-checkout/],
  ["a sparse checkout", d => { jobOf(d).steps[0].with["sparse-checkout"] = "docs"; }, /no ref, sparse-checkout/],
  ["a partial clone filter", d => { jobOf(d).steps[0].with.filter = "blob:none"; }, /no ref, sparse-checkout/],
  ["a third-party action", d => { jobOf(d).steps.push({ uses: `gitleaks/gitleaks-action@${"1".repeat(40)}` }); }, /only actions\/checkout may run here/],
  ["a local action", d => { jobOf(d).steps.push({ uses: "./.github/actions/setup-node" }); }, /only actions\/checkout may run here/],
  ["an unpinned checkout", d => { jobOf(d).steps[0].uses = "actions/checkout@v4"; }, /only actions\/checkout may run here/],
  ["an extra step", d => { jobOf(d).steps.push({ run: "true" }); }, /exactly three steps/],
  ["a download by curl", d => { installStep(d).run = installStep(d).run.replace(FETCH, "curl -fsSL -o x"); }, /fetched by one/],
  ["a floating version", d => { installStep(d).run = installStep(d).run.replace(/download\/v[\d.]+\/gitleaks_[\d.]+_/, "download/latest/gitleaks_"); }, /fetched by one/],
  ["a short checksum", d => { installStep(d).run = installStep(d).run.replace(/ [0-9a-f]{64} /, " abc123 "); }, /fetched by one/],
  ["another release host", d => { installStep(d).run = installStep(d).run.replace("https://github.com/gitleaks/", "https://example.org/gitleaks/"); }, /fetched by one/],
  ["BASE_SHA from the wrong field", d => { jobOf(d).env.BASE_SHA = "${{ github.sha }}"; }, /job env must be exactly/],
  ["HEAD_SHA from the wrong field", d => { jobOf(d).env.HEAD_SHA = "${{ github.event.pull_request.base.sha }}"; }, /job env must be exactly/],
  ["BEFORE_SHA from the wrong field", d => { jobOf(d).env.BEFORE_SHA = "${{ github.sha }}"; }, /job env must be exactly/],
  ["AFTER_SHA from the wrong field", d => { jobOf(d).env.AFTER_SHA = "${{ github.event.before }}"; }, /job env must be exactly/],
  ["EVENT_NAME from the wrong field", d => { jobOf(d).env.EVENT_NAME = "pull_request"; }, /job env must be exactly/],
  ["a sixth env variable", d => { jobOf(d).env.GITLEAKS_CONFIG = "/dev/null"; }, /job env must be exactly/],
  ["pull requests limited to branches", d => { d.on.pull_request = { branches: ["main"] }; }, /pull_request is unrestricted/],
  // The script.
  ["no strict mode", d => set(d, t => t.replace("set -euo pipefail", "set +e")), /set -euo pipefail/],
  ["errexit switched off later", d => set(d, t => t.replace("zeros=", "set +e\n          zeros=")), /switch off errexit/],
  ["the final scan swallowed", d => set(d, t => `${t.trimEnd()} || true\n`), /swallow a failure/],
  ["the final scan swallowed with a colon", d => set(d, t => `${t.trimEnd()} || :\n`), /swallow a failure/],
  ["a failure followed by true", d => set(d, t => `${t.trimEnd()}; true\n`), /swallow a failure/],
  ["a second config on the tree scan", d => set(d, t => t.replace('--config "${config}" .\n', '--config "${config}" --config /dev/null .\n')), /--config appears only|reviewed forms/],
  ["a second config on the range scan", d => set(d, t => t.replace('--log-opts="-m --text ${range}"', '--config /dev/null --log-opts="-m --text ${range}"')), /--config must appear once|reviewed forms/],
  ["a second config in common", d => set(d, t => t.replace("common=(--redact ", "common=(--config /dev/null --redact ")), /common must be exactly|--config appears only/],
  ["a canary with another config", d => set(d, t => t.replace('--config .gitleaks.toml "${work}/dir-canary"', '--config /dev/null "${work}/dir-canary"')), /reviewed forms/],
  ["the base config dropped", d => set(d, t => t.replace(/\n\s*configs\+=\("\$\{work\}\/base-config\.toml"\)/, "")), /must keep|extended once/],
  ["the base config read from the head", d => set(d, t => t.replace('git cat-file blob "${base}:.gitleaks.toml"', 'git cat-file blob "HEAD:.gitleaks.toml"')), /must keep/],
  ["a third config", d => set(d, t => t.replace('configs+=("${work}/base-config.toml")', 'configs+=("${work}/base-config.toml")\n            configs+=(/dev/null)')), /extended once/],
  ["the base of a push not used", d => set(d, t => t.replace('range="${BEFORE_SHA}..${AFTER_SHA}"; base="${BEFORE_SHA}";', 'range="${BEFORE_SHA}..${AFTER_SHA}";')), /must keep/],
  ["archives not opened", d => set(d, t => t.replace("--max-archive-depth 2 ", "--max-archive-depth 0 ")), /common must be exactly|narrows/],
  ["the extras scan dropped", d => set(d, t => t.replace(/\n\s*python3 -I "\$\{scandir\}" gitleaks "\$\{common\[@\]\}" --config "\$\{config\}" "\$\{work\}\/extras"/, "")), /reviewed forms/],
  ["the extras scanned by gitleaks dir directly", d => set(d, t => t.replace('python3 -I "${scandir}" gitleaks "${common[@]}" --config "${config}" "${work}/extras"', 'gitleaks dir "${common[@]}" --config "${config}" "${work}/extras"')), /never by gitleaks dir directly/],
  ["the dir canary scanned by gitleaks dir directly", d => set(d, t => t.replace('$(python3 -I "${scandir}" gitleaks "${common[@]}" --config .gitleaks.toml "${work}/dir-canary"', '$(gitleaks dir "${common[@]}" --config .gitleaks.toml "${work}/dir-canary"')), /never by gitleaks dir directly/],
  ["the read-boundary canary check dropped", d => set(d, t => t.replace(/\n\s*grep -q "finding rule=aws-access-token file=\$\{work\}\/dir-canary\/long\.txt[^\n]*/, "")), /must keep/],
  ["another directory-scan script", d => set(d, t => t.replace('scandir="${PWD}/.github/scripts/secret-scan-dir.py"', 'scandir="${PWD}/tools/scan.py"')), /must keep/],
  ["the extras never collected", d => set(d, t => t.replace('python3 -I "${extras}" "${work}/extras" "${tags[@]}" "${revs[@]}"', 'mkdir "${work}/extras"')), /must keep/],
  ["no tag messages in the scheduled scan", d => set(d, t => t.replace("tags=(--tag-messages)", "tags=()")), /must keep/],
  ["the scheduled scan of HEAD instead of main", d => set(d, t => t.replace("'refs/remotes/origin/main^{commit}'", "'HEAD^{commit}'")), /must keep/],
  ["the scheduled scan without tags", d => set(d, t => t.replace('range="${main} --tags"', 'range="${main}"')), /must keep/],
  ["the tree scan dropped", d => set(d, t => t.replace(/\n\s*python3 -I "\$\{scandir\}" gitleaks "\$\{common\[@\]\}" --config "\$\{config\}" \.\n/, "\n")), /reviewed forms|last command/],
  ["the tree scanned by gitleaks dir directly", d => set(d, t => t.replace('python3 -I "${scandir}" gitleaks "${common[@]}" --config "${config}" .', 'gitleaks dir "${common[@]}" --config "${config}" .')), /never by gitleaks dir directly/],
  ["the tree scan of a subdirectory", d => set(d, t => t.replace('--config "${config}" .\n', '--config "${config}" apps\n')), /reviewed forms|last command/],
  ["the tree scan before something else", d => set(d, t => `${t.trimEnd()}\n          echo done\n`), /last command/],
  ["--first-parent on the range", d => set(d, t => t.replace("-m --text ${range}", "--first-parent -m --text ${range}")), /reviewed forms|narrows/],
  ["no -m on the range", d => set(d, t => t.replace('--log-opts="-m --text ${range}"', '--log-opts="--text ${range}"')), /reviewed forms/],
  ["no --text on the range", d => set(d, t => t.replace('--log-opts="-m --text ${range}"', '--log-opts="-m ${range}"')), /reviewed forms/],
  ["no --text in the git canary", d => set(d, t => t.replace('--log-opts="-m --text HEAD"', '--log-opts="-m HEAD"')), /reviewed forms/],
  ["the git canary reading a different range", d => set(d, t => t.replace('--log-opts="-m --text HEAD"', '--log-opts="-m --text HEAD~0 --max-count=0"')), /reviewed forms/],
  ["the range scan of the last commit only", d => set(d, t => t.replace('--log-opts="-m --text ${range}"', '--log-opts="-m --text -1 ${range}"')), /reviewed forms/],
  ["a fifth gitleaks call", d => set(d, t => t.replace("commits=", 'gitleaks detect --no-git .\n          commits=')), /reviewed forms|other gitleaks/],
  ["BASE_SHA reassigned", d => set(d, t => t.replace("case ", 'BASE_SHA="${HEAD_SHA}"\n          case ')), /reassigned/],
  ["HEAD_SHA reassigned", d => set(d, t => t.replace("case ", 'HEAD_SHA="${BASE_SHA}"\n          case ')), /reassigned/],
  ["BEFORE_SHA reassigned", d => set(d, t => t.replace("case ", 'BEFORE_SHA="${zeros}"\n          case ')), /reassigned/],
  ["AFTER_SHA reassigned", d => set(d, t => t.replace("case ", 'AFTER_SHA="${BEFORE_SHA}"\n          case ')), /reassigned/],
  ["EVENT_NAME reassigned", d => set(d, t => t.replace("case ", 'EVENT_NAME=push\n          case ')), /reassigned/],
  ["an exit-code override", d => set(d, t => t.replace("--redact ", "--redact --exit-code 0 ")), /common must be exactly|narrows/],
  ["a baseline", d => set(d, t => t.replace("--redact ", "--redact --baseline-path /tmp/b.json ")), /common must be exactly|narrows/],
  ["partial redaction", d => set(d, t => t.replace("--redact ", "--redact=20 ")), /common must be exactly|narrows/],
  ["no redaction", d => set(d, t => t.replace("--redact ", "")), /common must be exactly/],
  ["inline allow comments honoured", d => set(d, t => t.replace("--ignore-gitleaks-allow ", "")), /common must be exactly/],
  ["verbose findings", d => set(d, t => t.replace("--log-level info ", "--log-level info --verbose ")), /common must be exactly|narrows/],
  ["workflow commands left on", d => set(d, t => t.replace(/\n\s*echo "::stop-commands::\$\(cat \/proc\/sys\/kernel\/random\/uuid\)"/, "")), /workflow commands are switched off/],
  ["the message of what is scanned removed", d => set(d, t => t.replace('echo "scanning ${commits} commits of ${range}"', "true")), /say what it scans/],
];
for (const [label, mutate, reason] of MUTATIONS) {
  test(`the secret-scan job check refuses: ${label}`, () => {
    const data = copy();
    mutate(data);
    assert.match(jobViolations(data).join("\n"), reason);
  });
}

// ---- the real-scanner tests in CI (#603) ----

test("the web job runs the secret-scan tests with the real scanner, at the secret-scan job's pin", () => {
  const data = copy();
  const steps = stepsOf(data.jobs.web);
  const install = steps.findIndex(s => typeof s.run === "string" && s.run.includes("gitleaks_") && s.run.includes("fetch-verified.sh"));
  const tests = steps.findIndex(s => s.run === "npm run test:supply-chain");
  assert.ok(install >= 0 && install < tests, "gitleaks is installed before npm run test:supply-chain");
  const run = steps[install].run;
  const pin = pinOf(jobOf(data));
  assert.ok(run.includes(`${FETCH} ${pin.url} ${pin.sha256} `), "the same URL and checksum as the secret-scan job");
  assert.match(run, /echo "GITLEAKS_BIN=\$\{RUNNER_TEMP\}\/gitleaks" >> "\$\{GITHUB_ENV\}"/);
  assert.equal(steps[install].if, undefined);
  assert.equal(steps[install]["continue-on-error"], undefined);
});

// ---- the scheduled full-history scan (#603) ----

// The weekly scan is ci.yml's job, run on a schedule and by hand: the same steps and env (so
// the scan step's own checks above cover it), a read-only token, and no other job or trigger.
function historyViolations(history, ci) {
  const out = [];
  const bad = (cond, message) => { if (cond) out.push(message); };
  bad(JSON.stringify(Object.keys(history.on ?? {}).sort()) !== JSON.stringify(["schedule", "workflow_dispatch"]), "the history scan runs on a schedule and by hand only");
  const cron = history.on?.schedule;
  bad(!Array.isArray(cron) || cron.length !== 1 || !/^\d{1,2} \d{1,2} \* \* [0-6]$/.test(cron[0]?.cron ?? ""), "one weekly schedule (minute, hour, any date, one day of the week)");
  bad(history.on?.workflow_dispatch !== null && JSON.stringify(history.on?.workflow_dispatch ?? {}) !== "{}", "a manual run takes no inputs");
  bad(JSON.stringify(history.permissions) !== JSON.stringify({ contents: "read" }), "the workflow token is contents: read");
  bad(JSON.stringify(Object.keys(history.jobs ?? {})) !== JSON.stringify(["secret-scan"]), "one job, secret-scan");
  const job = history.jobs?.["secret-scan"] ?? {};
  const reference = ci.jobs["secret-scan"];
  bad(JSON.stringify(job.steps) !== JSON.stringify(reference.steps), "the steps are exactly ci.yml's secret-scan steps");
  bad(JSON.stringify(job.env) !== JSON.stringify(reference.env), "the env is exactly ci.yml's secret-scan env");
  bad(JSON.stringify(job.permissions) !== JSON.stringify({ contents: "read" }), "the job token is contents: read");
  bad(job["runs-on"] !== reference["runs-on"], "the same runner as ci.yml");
  bad(!(Number(job["timeout-minutes"]) >= 10 && Number(job["timeout-minutes"]) <= 60), "timeout-minutes between 10 and 60");
  const extra = Object.keys(job).filter(k => !["runs-on", "timeout-minutes", "permissions", "env", "steps"].includes(k));
  bad(extra.length > 0, `the job must always run as written (no ${extra.join(", ")})`);
  bad(history.env !== undefined || history.defaults !== undefined, "no workflow env or defaults");
  return out;
}

test("the weekly full-history scan is ci.yml's secret-scan job on a schedule, read-only (#603)", () => {
  assert.deepEqual(historyViolations(copyHistory(), copy()), []);
});

const HISTORY_MUTATIONS = [
  ["a push trigger", d => { d.on.push = { branches: ["main"] }; }, /schedule and by hand only/],
  ["a pull_request_target trigger", d => { d.on.pull_request_target = {}; }, /schedule and by hand only/],
  ["a daily schedule", d => { d.on.schedule = [{ cron: "23 5 * * *" }]; }, /one weekly schedule/],
  ["two schedules", d => { d.on.schedule.push({ cron: "0 0 * * 3" }); }, /one weekly schedule/],
  ["an input that picks the range", d => { d.on.workflow_dispatch = { inputs: { range: { default: "HEAD" } } }; }, /takes no inputs/],
  ["a write token", d => { d.permissions = { contents: "write" }; }, /workflow token is contents: read/],
  ["a job write token", d => { d.jobs["secret-scan"].permissions = { contents: "read", issues: "write" }; }, /job token is contents: read/],
  ["a second job", d => { d.jobs.report = { "runs-on": "ubuntu-24.04", steps: [{ run: "true" }] }; }, /one job/],
  ["a changed scan step", d => { d.jobs["secret-scan"].steps[2].run = "true\n"; }, /exactly ci.yml's secret-scan steps/],
  ["an extra step", d => { d.jobs["secret-scan"].steps.push({ run: "true" }); }, /exactly ci.yml's secret-scan steps/],
  ["a different event value", d => { d.jobs["secret-scan"].env.EVENT_NAME = "push"; }, /exactly ci.yml's secret-scan env/],
  ["a job condition", d => { d.jobs["secret-scan"].if = "false"; }, /always run as written/],
  ["allowed to fail", d => { d.jobs["secret-scan"]["continue-on-error"] = true; }, /always run as written/],
  ["a workflow env", d => { d.env = { GITLEAKS_CONFIG: "/dev/null" }; }, /no workflow env/],
];
for (const [label, mutate, reason] of HISTORY_MUTATIONS) {
  test(`the history scan check refuses: ${label}`, () => {
    const data = copyHistory();
    mutate(data);
    assert.match(historyViolations(data, copy()).join("\n"), reason);
  });
}

// ---- the config and its allowlist ----

const EXACT_PATH = /^\^[A-Za-z0-9_\-/]+(?:\\\.[A-Za-z0-9_-]+)+\$$/; // ^dir/file\.ext$ : one file, no wildcard

// The longest run of characters that a regex matches literally: an escaped character counts,
// a wildcard `.`, a class, a group, a quantified character and an anchor do not.
function longestLiteralRun(regex) {
  let run = 0;
  let best = 0;
  const end = () => { best = Math.max(best, run); run = 0; };
  for (let i = 0; i < regex.length;) {
    const c = regex[i];
    if (c === "\\") {
      if (/[dDwWsSbB]/.test(regex[i + 1] ?? "")) end(); else run++;
      i += 2;
    } else if (c === "[") {
      let j = i + 1;
      if (regex[j] === "^") j++;
      if (regex[j] === "]") j++;
      while (j < regex.length && regex[j] !== "]") j += regex[j] === "\\" ? 2 : 1;
      end();
      i = j + 1;
    } else if (c === "{") {
      run = Math.max(0, run - 1);
      end();
      i = regex.indexOf("}", i) + 1 || regex.length;
    } else if (c === "*" || c === "+" || c === "?") {
      run = Math.max(0, run - 1);
      end();
      i++;
    } else if (c === "(" && regex.startsWith("(?", i)) {
      end();
      i += regex[i + 2] === ":" ? 3 : 2;
    } else if (c === "(" || c === ")" || c === "|" || c === "." || c === "^" || c === "$") {
      end();
      i++;
    } else {
      run++;
      i++;
    }
  }
  end();
  return best;
}

function allowlistViolations(config) {
  const out = [];
  const lists = [
    ...(config.allowlists ?? []).map((a, i) => ({ where: `allowlists[${i}]`, a })),
    ...(config.rules ?? []).flatMap(r => (r.allowlists ?? []).map((a, i) => ({ where: `rule ${r.id} allowlists[${i}]`, a }))),
  ];
  if (config.allowlist) out.push("the legacy [allowlist] table is not used; use [[allowlists]]");
  for (const { where, a } of lists) {
    const known = new Set(["description", "condition", "paths", "regexes", "targetRules", "regexTarget"]);
    for (const key of Object.keys(a)) if (!known.has(key)) out.push(`${where}: '${key}' is not allowed (stopwords, commits and other switches are refused)`);
    if (typeof a.description !== "string" || a.description.trim().length < 20) out.push(`${where}: needs a description that gives the reason`);
    const paths = a.paths ?? [];
    const regexes = a.regexes ?? [];
    if (paths.length === 0) out.push(`${where}: needs the exact file it applies to (paths)`);
    if (regexes.length === 0) out.push(`${where}: a path alone would allow the whole file; add the exact value (regexes)`);
    if (a.condition !== "AND") out.push(`${where}: condition must be "AND" (the default OR makes every criterion allow on its own)`);
    if (a.regexTarget !== undefined && !["match", "secret"].includes(a.regexTarget)) out.push(`${where}: regexTarget must be match or secret, not ${a.regexTarget}`);
    for (const p of paths) if (!EXACT_PATH.test(p)) out.push(`${where}: path ${p} must be one anchored file (^dir/file\\.ext$), not a directory or a pattern`);
    for (const r of regexes) {
      if (!r.startsWith("^") && !r.includes("(?m)") || !r.endsWith("$") || r.endsWith("\\$")) out.push(`${where}: regex ${JSON.stringify(r.slice(0, 40))} must be anchored ^...$ to the whole matched text`);
      if (longestLiteralRun(r) < 8) out.push(`${where}: regex ${JSON.stringify(r.slice(0, 40))} is too broad (it needs a literal run of 8 or more characters; an unescaped . is a wildcard)`);
    }
    if ((a.targetRules ?? []).length !== 1) out.push(`${where}: name the one rule it silences (targetRules)`);
  }
  return out;
}

const LOCAL_RULES = ["omg-gateway-key", "omg-session-cookie", "omg-file-encryption-key", "omg-url-credentials"];
const config = () => readConfig(readLocalFromRepo(CONFIG_FILE));

test("the gitleaks config extends the default rules unchanged and has a narrow allowlist (#596)", () => {
  const c = config();
  assert.deepEqual(c.extend, { useDefault: true }, "[extend] has useDefault = true and nothing else (no path, url, disabledRules)");
  assert.equal(c.disabledRules, undefined);
  assert.deepEqual(Object.keys(c).sort(), ["allowlists", "extend", "rules", "title"], "no other top-level table (no [allowlist], no disabled rules)");
  assert.deepEqual(allowlistViolations(c), []);
  assert.deepEqual((c.rules ?? []).map(r => r.id).sort(), [...LOCAL_RULES].sort(), "the only local rules are this repository's own, so none shadows a default rule id");
  for (const rule of c.rules) {
    assert.ok(rule.id.startsWith("omg-"), rule.id);
    assert.ok(rule.keywords?.length > 0, `${rule.id} has keywords`);
    assert.equal(rule.allowlists, undefined, `${rule.id}: allowlists belong in the reviewed list at the end of the file`);
    assert.equal(rule.path, undefined);
  }
  assert.equal(existsSync(join(root, ".gitleaksignore")), false, "no .gitleaksignore (a fingerprint list would silence findings outside the config)");
  const tracked = spawnSync("git", ["ls-files"], { cwd: root, encoding: "utf8", env: gitEnv() }).stdout.split("\n");
  assert.deepEqual(tracked.filter(f => /(^|\/)\.gitleaksignore$/.test(f)), []);
  assert.deepEqual(tracked.filter(f => /(^|\/)\.gitleaks\.toml$/.test(f) && f !== CONFIG_FILE), [], "one config only");
});

test("every allowlist entry in the real config has a unique reason", () => {
  const reasons = config().allowlists.map(a => a.description);
  assert.equal(new Set(reasons).size, reasons.length);
});

const FIXTURE_LIST = { description: "Test-only value in one named file; see the test module.", condition: "AND", paths: ["^apps/gateway/src/example\\.rs$"], regexes: ["^exact-test-value-1234$"], targetRules: ["generic-api-key"] };
const LIST_MUTATIONS = [
  ["a whole directory", { paths: ["^tests/.*$"] }, /one anchored file/],
  ["a directory prefix", { paths: ["^tests/"] }, /one anchored file/],
  ["every rust file", { paths: ["^.*\\.rs$"] }, /one anchored file/],
  ["a glob", { paths: ["tests/**"] }, /one anchored file/],
  ["an unanchored path", { paths: ["example\\.rs"] }, /one anchored file/],
  ["no path", { paths: [] }, /exact file/],
  ["no value", { regexes: [] }, /whole file/],
  ["a match-all regex", { regexes: ["^.*$"] }, /too broad/],
  ["only wildcards", { regexes: ["^........$"] }, /too broad/],
  ["an unescaped dot standing for a character", { regexes: ["^a.b.c.d.e$"] }, /too broad/],
  ["a short regex", { regexes: ["^secret$"] }, /too broad/],
  ["a class-only regex", { regexes: ["^[A-Za-z0-9]+$"] }, /too broad/],
  ["a quantified regex", { regexes: ["^abcdefgh+$"] }, /too broad/],
  ["a substring regex (no anchors)", { regexes: ["exact-test-value-1234"] }, /anchored/],
  ["a prefix regex", { regexes: ["^exact-test-value-1234"] }, /anchored/],
  ["a suffix regex", { regexes: ["exact-test-value-1234$"] }, /anchored/],
  ["OR semantics", { condition: "OR" }, /condition must be "AND"/],
  ["default semantics", { condition: undefined }, /condition must be "AND"/],
  ["no reason", { description: "" }, /description/],
  ["a thin reason", { description: "test" }, /description/],
  ["stopwords", { stopwords: ["example"] }, /stopwords/],
  ["a commit scope", { commits: ["a".repeat(40)] }, /commits/],
  ["no rule named", { targetRules: [] }, /name the one rule/],
  ["two rules named", { targetRules: ["generic-api-key", "private-key"] }, /name the one rule/],
  ["a line regexTarget", { regexTarget: "line" }, /regexTarget/],
];
test("a fixture allowlist entry passes the narrowness check", () => {
  assert.deepEqual(allowlistViolations({ allowlists: [FIXTURE_LIST] }), []);
  assert.deepEqual(allowlistViolations({ allowlists: [{ ...FIXTURE_LIST, regexTarget: "match", regexes: ['^tokens\\.css": "[0-9a-f]{64}"$'] }] }), []);
  assert.deepEqual(allowlistViolations({ allowlists: [{ ...FIXTURE_LIST, regexes: ["^(?:first-fixture-marker|second-fixture-marker)$"] }] }), []);
});
for (const [label, change, reason] of LIST_MUTATIONS) {
  test(`the allowlist check refuses ${label}`, () => {
    const entry = { ...FIXTURE_LIST, ...change };
    for (const key of Object.keys(entry)) if (entry[key] === undefined) delete entry[key];
    assert.match(allowlistViolations({ allowlists: [entry] }).join("\n"), reason);
  });
}
test("a rule-level allowlist and the legacy table are checked too", () => {
  assert.match(allowlistViolations({ rules: [{ id: "r", allowlists: [{ ...FIXTURE_LIST, paths: ["^src/"] }] }] }).join("\n"), /rule r allowlists\[0\].*one anchored file/);
  assert.match(allowlistViolations({ allowlist: { paths: ["^.*$"] } }).join("\n"), /legacy/);
});

// ---- the project's own rules ----

const rule = id => config().rules.find(r => r.id === id);
const jsRegExp = r => new RegExp(r.regex.replace(/^\(\?i\)/, ""), r.regex.startsWith("(?i)") ? "i" : "");

test("the AWS key generator draws only keys outside the pinned scanner's skip rules", () => {
  assert.equal(entropy(SKIPPED_AWS[0]).toFixed(6), "2.928213", "the entropy gitleaks reported for it");
  for (const key of SKIPPED_AWS) {
    assert.match(key, /^AKIA[A-Z2-7]{16}$/);
    assert.equal(awsReported(key), false, key.slice(0, 8));
  }
  for (let i = 0; i < 20_000; i++) {
    const key = fakes.aws();
    assert.match(key, /^AKIA[A-Z2-7]{16}$/);
    assert.ok(awsReported(key), key.slice(0, 8));
  }
});

test("omg-gateway-key matches inference keys and admin tokens, also fused to other text, and nothing looser", () => {
  const re = jsRegExp(rule("omg-gateway-key"));
  const uuid = "a1".repeat(16);
  const secret = "c3".repeat(32);
  for (const token of [`omg_${uuid}.${secret}`, `omg_admin_${uuid}.${secret}`]) {
    for (const text of [token, `Authorization: Bearer ${token}`, `"${token}"`, `pre_${token}`, `x${token}`, `${token}_suffix`]) assert.ok(re.test(text), text.slice(0, 20));
  }
  for (const text of [`omg_${uuid}.${"c3".repeat(31)}`, `omg_${"a1".repeat(15)}.${secret}`, `omg_${uuid}:${secret}`, "omg_bad.secret", `omg_admin_${"0".repeat(32)}.${"z".repeat(64)}`, "omg_admin_"]) assert.equal(re.test(text), false, text.slice(0, 16));
  assert.ok(rule("omg-gateway-key").keywords.includes("omg_"));
  assert.ok(re.test(fakes.gateway()));
});

test("omg-session-cookie matches a session or CSRF cookie value of 64 hex characters", () => {
  const re = jsRegExp(rule("omg-session-cookie"));
  const hex = "9f".repeat(32);
  for (const text of [`omg_session=${hex}`, `Cookie: a=b; omg_csrf=${hex}`, `Set-Cookie: omg_session=${hex}; Path=/; HttpOnly`, `pre_omg_session=${hex}`]) assert.ok(re.test(text), text.slice(0, 20));
  for (const text of [`omg_session=${"9f".repeat(31)}`, "omg_session=test-session", "omg_csrf=test-csrf", `omg_session: ${hex}`, `omg_other=${hex}`, "omg_session={session}"]) assert.equal(re.test(text), false, text);
  assert.ok(re.test(fakes.session()));
  assert.deepEqual(rule("omg-session-cookie").keywords.sort(), ["omg_csrf", "omg_session"]);
});

test("omg-file-encryption-key matches a key id and 32 base64 bytes held in a FILE...KEY variable", () => {
  const re = jsRegExp(rule("omg-file-encryption-key"));
  const b64 = "Qr7Xm2Zk9Lp4Wn8Tv3Bc6Yd1Fg5Hj0Sa2Ue4Io7Pq9A";
  assert.equal(b64.length, 43);
  for (const text of [`GATEWAY_FILE_KEYS=k2026a:${b64}=`, `export GATEWAY_FILE_KEYS="k2026a:${b64}="`, `OMG_TEST_FILE_KEYS: k1.b-2_c:${b64}=`, `file_keys = 'id:${b64}='`, `GATEWAY_FILE_KEYS=k1:${b64}=,k2:${b64}=`]) assert.ok(re.test(text), text.slice(0, 30));
  for (const text of [`GATEWAY_FILE_KEYS=k2026a:${b64.slice(1)}=`, "GATEWAY_FILE_KEYS=k2026a:<base64 32 bytes>", "GATEWAY_FILE_ENCRYPTION_KEYS_ENV=GATEWAY_FILE_KEYS", `OTHER_SETTING=k2026a:${b64}=`, `GATEWAY_FILE_KEYS=${b64}=`, `GATEWAY_FILE_KEYS=k2026a:${b64}`]) assert.equal(re.test(text), false, text.slice(0, 30));
  assert.ok(re.test(fakes.fileKey()));
  assert.equal(rule("omg-file-encryption-key").secretGroup, 1);
});

test("omg-url-credentials matches a long password in a URL and leaves placeholders alone", () => {
  const re = jsRegExp(rule("omg-url-credentials"));
  const url = (scheme, user, password, host) => `${scheme}://${user}:${password}@${host}`; // pieces: no credential-shaped literal in this file
  for (const text of [fakes.url(), url("https", "operator", "Zq8Lm2Xv5Rt9Kp", "api.vendor.example/v1"), `url = "${url("amqps", "svc", "Wt6Yb1Nc5Hd8Jf3Gs", "broker.internal:5671")}"`]) assert.ok(re.test(text), text.slice(0, 24));
  for (const text of [
    "postgres://postgres:postgres@db:5432/gateway", "postgres://gateway:gateway@127.0.0.1:5432/gateway", "postgres://user:pass@host/db", "postgres://u:password@localhost/db",
    "postgres://u:${DB_PASSWORD_VALUE}@h/db", "postgres://u:$DB_PASSWORD_VALUE@h/db", "postgres://u:<your-password-here>@h/db", "postgres://u:*************@h/db", "https://example.com/path:with@at",
    "postgres://u:{{ .Values.password }}@h/db", "postgres://u:%(password)s_long_name@h/db".replaceAll("%", "$"),
  ]) assert.equal(re.test(text), false, text);
  assert.equal(rule("omg-url-credentials").entropy, 3);
  assert.equal(rule("omg-url-credentials").secretGroup, 1);
});

// ---- ignored secret locations ----

// Where this repository's tools write secrets or where people keep them. A file here must stay
// out of git and out of the image build context. Inside the trees the image does build from
// (apps/gateway/src, apps/web/public, tools/*/src) the context is deny-by-default turned
// allow-by-directory, so these paths are the ones the explicit exclusions have to catch.
const SECRET_PLACES = [
  ".env", ".env.local", ".env.production", "apps/web/.env.local", "apps/web/public/.env", "apps/web/public/.env.local", "apps/gateway/src/.env",
  "ai.env", "boat.env", "deploy/anything.env", "apps/gateway/src/anything.env", "apps/web/public/anything.env", "tools/loadgen/src/anything.env",
  "anything.env.local", "apps/web/public/anything.env.local", "apps/gateway/src/anything.env.production",
  ".envrc", "apps/gateway/src/.envrc", ".netrc", "apps/web/public/.netrc", ".pgpass", "apps/web/public/.pgpass", ".git-credentials", "tools/loadgen/src/.git-credentials",
  ".local/staging/staging.env", ".local/staging/local-ca.key", ".local/loadtest/stack.env", ".local/loadtest/userlist.txt", ".local/enterprise-rebuild/demo-runtime.env",
  "apps/web/.local/state.json", "tools/loadgen/src/.local/state",
];
// Excluded from the image build context only (git does not ignore them): key material and the like.
const DOCKER_ONLY_PLACES = [
  "apps/web/public/server.pem", "apps/gateway/src/server.key", "tools/loadgen/src/store.p12", "apps/web/public/store.pfx",
  "apps/gateway/src/secrets/token", "apps/web/public/secrets/token", "apps/web/public/backups/dump.sql", "apps/gateway/src/state.bak",
];
// Tracked examples: they must stay tracked, so the ignore rules may not catch them.
const TRACKED_EXAMPLES = [".env.example", ".env.demo.example", "apps/web/.env.example", "deploy/staging/staging.env.example"];
// Where the tools write: the paths must still appear in the scripts, or this list is stale.
const WRITERS = [["scripts/staging.py", ".local"], ["scripts/staging.py", "staging.env"], ["scripts/loadtest.py", ".local/loadtest"], ["scripts/demo-runtime.py", ".local/enterprise-rebuild/demo-runtime.env"]];

function gitIgnores(gitignore, paths) {
  const dir = mkdtempSync(join(tmpdir(), "gitignore-"));
  try {
    const git = (...args) => spawnSync("git", ["-c", "core.excludesFile=/dev/null", ...args], { cwd: dir, encoding: "utf8", env: gitEnv() });
    assert.equal(git("init", "-q").status, 0);
    writeFileSync(join(dir, ".gitignore"), gitignore);
    return Object.fromEntries(paths.map(p => [p, git("check-ignore", "-q", "--no-index", p).status === 0]));
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// Docker's .dockerignore rules (moby/patternmatcher): patterns in order, the last one that
// matches the path or one of its parent directories decides; `!` re-includes.
function dockerPatternToRegExp(pattern) {
  let out = "";
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === "*" && pattern[i + 1] === "*") {
      if (pattern[i + 2] === "/") { out += "(?:.*/)?"; i += 2; } else { out += ".*"; i += 1; }
    } else if (c === "*") out += "[^/]*";
    else if (c === "?") out += "[^/]";
    else out += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${out}$`);
}
function inBuildContext(dockerignore, path) {
  const patterns = dockerignore.split("\n").map(l => l.trim()).filter(l => l && !l.startsWith("#"));
  const parents = [];
  const parts = path.split("/");
  for (let i = 1; i <= parts.length; i++) parents.push(parts.slice(0, i).join("/"));
  let excluded = false;
  for (const raw of patterns) {
    const negated = raw.startsWith("!");
    const re = dockerPatternToRegExp(negated ? raw.slice(1) : raw);
    if (parents.some(p => re.test(p))) excluded = !negated;
  }
  return !excluded;
}

function secretPlaceViolations(gitignore, dockerignore) {
  const out = [];
  const ignored = gitIgnores(gitignore, [...SECRET_PLACES, ...TRACKED_EXAMPLES]);
  for (const p of SECRET_PLACES) if (!ignored[p]) out.push(`${p} is not ignored by git`);
  for (const p of TRACKED_EXAMPLES) if (ignored[p]) out.push(`${p} is a tracked example but .gitignore ignores it`);
  for (const p of [...SECRET_PLACES, ...DOCKER_ONLY_PLACES]) if (inBuildContext(dockerignore, p)) out.push(`${p} would enter the image build context`);
  for (const p of ["Dockerfile", "apps/gateway/src/main.rs", "apps/web/src/main.tsx", "Cargo.toml"]) if (!inBuildContext(dockerignore, p)) out.push(`${p} is a build input but .dockerignore excludes it (the matcher or the file is wrong)`);
  return out;
}

const realIgnores = () => [readLocalFromRepo(".gitignore"), readLocalFromRepo(".dockerignore")];
const drop = (text, ...patterns) => text.split("\n").filter(l => !patterns.includes(l.trim())).join("\n");

test("generated-secret locations are ignored by git and absent from the image build context (#596)", () => {
  assert.deepEqual(secretPlaceViolations(...realIgnores()), []);
});

test("the tracked example files are tracked and no tracked file is matched by an ignore rule", () => {
  const tracked = new Set(spawnSync("git", ["ls-files"], { cwd: root, encoding: "utf8", env: gitEnv() }).stdout.split("\n"));
  for (const p of TRACKED_EXAMPLES) assert.ok(tracked.has(p), p);
  assert.deepEqual([...tracked].filter(f => /\.env$/.test(f)), [], "no tracked file ends in .env");
  const ignoredButTracked = spawnSync("git", ["-c", "core.excludesFile=/dev/null", "ls-files", "-ci", "--exclude-standard"], { cwd: root, encoding: "utf8", env: gitEnv() });
  assert.equal(ignoredButTracked.status, 0, ignoredButTracked.stderr);
  assert.equal(ignoredButTracked.stdout.trim(), "", "a tracked file is also ignored");
});

test("the secret location list matches what the tools write", () => {
  for (const [file, needle] of WRITERS) assert.ok(readLocalFromRepo(file).includes(needle), `${file} no longer mentions ${needle}`);
});

// Each group of equivalent lines: dropping all of them must un-ignore the place.
const GIT_GROUPS = [
  [["*.env"], "boat.env"], [["*.env"], "apps/web/public/anything.env"], [[".env", "*.env"], ".env"], [["ai.env", "*.env"], "ai.env"],
  [[".env.*", "*.env.*"], ".env.local"], [["*.env.*"], "anything.env.local"], [[".env.*", "*.env.*"], "apps/web/.env.local"],
  [[".envrc"], ".envrc"], [[".netrc"], ".netrc"], [[".pgpass"], "apps/web/public/.pgpass"], [[".git-credentials"], ".git-credentials"],
  [[".local/"], ".local/loadtest/userlist.txt"], [[".local/"], "apps/web/.local/state.json"],
];
for (const [patterns, place] of GIT_GROUPS) {
  test(`dropping ${patterns.join(" and ")} from .gitignore is noticed (${place})`, () => {
    const [gitignore, dockerignore] = realIgnores();
    assert.ok(patterns.every(p => gitignore.split("\n").some(l => l.trim() === p)), "the pattern is in .gitignore");
    assert.match(secretPlaceViolations(drop(gitignore, ...patterns), dockerignore).join("\n"), new RegExp(`${place.replaceAll(".", "\\.")} is not ignored by git`));
  });
}
test("re-including a secret file in .gitignore, or ignoring a tracked example, is noticed", () => {
  const [gitignore, dockerignore] = realIgnores();
  const found = text => secretPlaceViolations(text, dockerignore).join("\n");
  assert.match(found(`${gitignore}\n!ai.env\n`), /ai\.env is not ignored by git/);
  assert.match(found(`${gitignore}\n!*.env\n`), /boat\.env is not ignored by git/);
  assert.match(found(`${gitignore}\n!.envrc\n`), /\.envrc is not ignored by git/);
  assert.match(found(`${gitignore}\n.env.example\n`), /\.env\.example is a tracked example/);
  assert.match(found(`${gitignore}\n*.example\n`), /is a tracked example/);
});

const DOCKER_GROUPS = [
  [["**/*.env"], "apps/web/public/anything.env"], [["**/.env", "**/*.env"], "apps/gateway/src/.env"], [["**/.env.*", "**/*.env.*"], "apps/web/public/.env.local"],
  [["**/*.env.*"], "apps/gateway/src/anything.env.production"], [["**/.envrc"], "apps/gateway/src/.envrc"], [["**/.netrc"], "apps/web/public/.netrc"],
  [["**/.pgpass"], "apps/web/public/.pgpass"], [["**/.git-credentials"], "tools/loadgen/src/.git-credentials"],
  [["**/.local", "**/.local/**"], "tools/loadgen/src/.local/state"],
  [["**/*.pem"], "apps/web/public/server.pem"], [["**/*.key"], "apps/gateway/src/server.key"], [["**/*.p12"], "tools/loadgen/src/store.p12"], [["**/*.pfx"], "apps/web/public/store.pfx"],
  [["**/secrets", "**/secrets/**"], "apps/gateway/src/secrets/token"], [["**/backups", "**/backups/**"], "apps/web/public/backups/dump.sql"], [["**/*.bak"], "apps/gateway/src/state.bak"],
];
for (const [patterns, place] of DOCKER_GROUPS) {
  test(`dropping ${patterns.join(" and ")} from .dockerignore is noticed (${place})`, () => {
    const [gitignore, dockerignore] = realIgnores();
    assert.ok(patterns.every(p => dockerignore.split("\n").some(l => l.trim() === p)), "the pattern is in .dockerignore");
    assert.match(secretPlaceViolations(gitignore, drop(dockerignore, ...patterns)).join("\n"), new RegExp(`${place.replaceAll(".", "\\.")} would enter the image build context`));
  });
}
test("re-including a secret path in .dockerignore, or excluding the whole context, is noticed", () => {
  const [gitignore, dockerignore] = realIgnores();
  const found = text => secretPlaceViolations(gitignore, text).join("\n");
  for (const path of ["apps/gateway/src/anything.env", "apps/web/public/server.pem", "apps/gateway/src/secrets/token", "apps/web/public/.netrc"]) {
    assert.match(found(`${dockerignore}\n!${path}\n`), new RegExp(`${path.replaceAll(".", "\\.")} would enter`), path);
  }
  assert.match(found("**\n"), /build input but \.dockerignore excludes it/);
});

test("the docs state what the ignore files do not protect", () => {
  const docs = readLocalFromRepo("docs/verification.md");
  assert.match(docs, /apps\/gateway\/src/);
  assert.match(docs, /re-include/i);
});

test("the made-up credential generators produce the shapes the rules look for", () => {
  assert.match(fakes.aws(), /^AKIA[A-Z2-7]{16}$/);
  assert.match(fakes.gateway(), /^omg_[0-9a-f]{32}\.[0-9a-f]{64}$/);
  assert.match(fakes.session(), /^omg_session=[0-9a-f]{64}$/);
  assert.match(fakes.fileKey(), /^GATEWAY_FILE_KEYS=k\d{4}:[A-Za-z0-9]{43}=$/);
});

// git sets GIT_DIR and GIT_INDEX_FILE when it runs a hook, and neither `cwd` nor `git -C`
// overrides them: a `git init` that inherits them re-initialises that repository (from a
// linked worktree it is marked bare) and never creates the scratch one. Found when this
// suite, run that way, did it to a real clone. So the suites' git calls drop every inherited
// GIT_* variable (gitEnv here, the same filter in the other fixtures).
test("the git fixtures act on their own repository when GIT_DIR is inherited", t => {
  const sentinel = mkdtempSync(join(tmpdir(), "inherited-git-"));
  const scratch = mkdtempSync(join(tmpdir(), "inherited-git-"));
  t.after(() => { rmSync(sentinel, { recursive: true, force: true }); rmSync(scratch, { recursive: true, force: true }); });
  git(sentinel, "init", "--quiet");
  const state = () => `${git(sentinel, "config", "--local", "--list")}\n${git(sentinel, "for-each-ref")}\n${git(sentinel, "status", "--porcelain")}`;
  const before = state();
  const inherited = { GIT_DIR: process.env.GIT_DIR, GIT_INDEX_FILE: process.env.GIT_INDEX_FILE };
  // As from a hook of a linked worktree: a git directory that does not end in /.git.
  process.env.GIT_DIR = join(sentinel, ".git", "worktrees", "none");
  process.env.GIT_INDEX_FILE = join(sentinel, ".git", "index");
  try {
    assert.deepEqual(Object.keys(gitEnv()).filter(key => ["GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE", "GIT_COMMON_DIR"].includes(key)), []);
    git(scratch, "init", "--quiet");
    writeFileSync(join(scratch, "a.txt"), "a\n");
    commitAll(scratch, "fixture");
  } finally {
    for (const [key, value] of Object.entries(inherited)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; }
  }
  assert.ok(existsSync(join(scratch, ".git")), "the scratch repository was created");
  assert.equal(state(), before, "the inherited repository was not touched");
});

// Every direct git call in a test file names its environment. The whole call is read, so
// one spread over several lines counts, and so does a new test file.
test("no test file runs git with the inherited GIT_* environment", () => {
  const files = spawnSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "tests"], { cwd: root, encoding: "utf8", env: gitEnv() });
  assert.equal(files.status, 0, files.stderr);
  const bare = {};
  for (const file of files.stdout.split("\0").filter(name => /\.(?:[cm]?[jt]sx?)$/.test(name) && existsSync(join(root, name)))) {
    const text = readLocalFromRepo(file);
    for (const match of text.matchAll(/\b(?:spawnSync|execFileSync|spawn|execFile)\(\s*["']git["']/g)) {
      let depth = 0, end = match.index;
      for (; end < text.length; end++) { if (text[end] === "(") depth++; else if (text[end] === ")" && --depth === 0) break; }
      if (!/\benv:\s*(?:gitEnv\(\)|\{\s*\.\.\.gitEnv\(\))/.test(text.slice(match.index, end))) bare[file] = (bare[file] ?? 0) + 1;
    }
  }
  assert.deepEqual(bare, {}, "every git call must use env: gitEnv()");
  assert.match(readLocalFromRepo("tests/vendored-advisories.test.mjs"), /filter\(\(\[key\]\) => !key\.startsWith\("GIT_"\)\)/, "the vendored-advisories fixture drops inherited GIT_* variables");
  assert.match(readLocalFromRepo("tests/spark-env.test.py"), /for _name in \[name for name in os\.environ if name\.startswith\("GIT_"\)\]:\n    del os\.environ\[_name\]/, "the spark-env tests drop inherited GIT_* variables");
  assert.match(readLocalFromRepo("tests/spark-test.test.py"), /for _name in \[name for name in os\.environ if name\.startswith\("GIT_"\)\]:\n    del os\.environ\[_name\]/, "the spark-test tests drop inherited GIT_* variables");
  assert.match(readLocalFromRepo("tests/spark-test-script.test.py"), /for _name in \[name for name in os\.environ if name\.startswith\("GIT_"\)\]:\n    del os\.environ\[_name\]/, "the spark-test script tests drop inherited GIT_* variables");
});
