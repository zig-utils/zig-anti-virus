//! File formats, containers and normalisers, streamed with bounded memory.
//! See docs/DESIGN.md for the design this module implements.

pub const types = @import("types.zig");
pub const ftm = @import("ftm.zig");
pub const subtype = @import("subtype.zig");
pub const js_file = @import("js_file.zig");
pub const detect = @import("detect.zig");
pub const scan = @import("scan.zig");
pub const decode = @import("decode.zig");
pub const inflate = @import("inflate.zig");
pub const gzip = @import("gzip.zig");
pub const bzip2 = @import("bzip2.zig");
pub const lzma = @import("lzma.zig");
pub const xz = @import("xz.zig");
pub const zstd = @import("zstd.zig");
pub const archive = @import("archive.zig");
pub const tar = @import("tar.zig");
pub const cpio = @import("cpio.zig");
pub const zip = @import("zip.zig");
pub const pe = @import("pe.zig");
pub const elf = @import("elf.zig");
pub const macho = @import("macho.zig");
pub const ole2 = @import("ole2.zig");
pub const iso9660 = @import("iso9660.zig");
pub const cab = @import("cab.zig");
pub const lzx = @import("lzx.zig");
pub const lzfse = @import("lzfse.zig");
pub const dmg = @import("dmg.zig");
pub const nsis = @import("nsis.zig");
pub const chm = @import("chm.zig");
pub const upx = @import("unpack/upx.zig");
pub const ooxml = @import("ooxml.zig");
pub const vba = @import("vba.zig");
pub const html_norm = @import("html_norm.zig");
pub const text_norm = @import("text_norm.zig");
pub const mime = @import("mime.zig");
pub const collect = @import("collect.zig");
pub const pdf = @import("pdf.zig");
pub const js_norm = @import("js_norm.zig");
pub const rtf = @import("rtf.zig");
pub const sevenzip = @import("sevenzip.zig");
/// Vectorized search for short record signatures (embedded ZIP, CAB and 7z headers).
pub const sigsearch = @import("sigsearch.zig");
pub const bcj = @import("bcj.zig");
pub const pdf_filter = @import("pdf_filter.zig");
pub const pdf_crypt = @import("pdf_crypt.zig");
/// Reference vectors (tests, fuzzing, benchmarks).
pub const fixtures = @import("fixtures/fixtures.zig");
/// Document fixtures: PDF, RTF and 7z (fixtures/documents.ts).
pub const docs = @import("fixtures/docs.zig");
/// The adversarial corpus (P5.17), for tools/adversarial_mem.zig.
pub const adversarial = @import("adversarial.zig");

test {
    _ = sigsearch;
    _ = types;
    _ = ftm;
    _ = subtype;
    _ = js_file;
    _ = detect;
    _ = scan;
    _ = decode;
    _ = inflate;
    _ = gzip;
    _ = bzip2;
    _ = lzma;
    _ = xz;
    _ = zstd;
    _ = archive;
    _ = tar;
    _ = cpio;
    _ = zip;
    _ = pe;
    _ = elf;
    _ = macho;
    _ = ole2;
    _ = iso9660;
    _ = cab;
    _ = lzx;
    _ = lzfse;
    _ = dmg;
    _ = nsis;
    _ = chm;
    _ = upx;
    _ = ooxml;
    _ = vba;
    _ = html_norm;
    _ = text_norm;
    _ = mime;
    _ = collect;
    _ = pdf;
    _ = js_norm;
    _ = rtf;
    _ = sevenzip;
    _ = bcj;
    _ = pdf_filter;
    _ = pdf_crypt;
    _ = adversarial;
}
