# .3p file format, versions 2.0 to 7.0

Format 2.0 is written by 3P 18.40 and later. Format 3.0 (3P 18.43) is format 2.0 plus three block kinds (section 8); 18.43
writes it only for files that use one of them, so every other file is still 2.0 and byte-identical to 18.42's output. 3P 18.40 also reads format 1, the headerless files written by 18.37–18.39.
This document specifies the **container**: headers, block framing, checksums and versioning. The bitstreams
inside a block (LZ + rANS, the context-mixing model, Turbo LZ + Huffman, the JPEG model) are defined by the
reference implementation (`engine3p.hpp`, `turbo3p.hpp`) at the version that wrote the file.

All integers are little-endian. A **varint** is unsigned LEB128 (7 bits per byte, low bits first, at most 10 bytes).
**CRC-32** is the zlib/PNG CRC (polynomial 0xEDB88320, initial value 0xFFFFFFFF, final XOR 0xFFFFFFFF).

## 1. Outer header (14 bytes, every format-2 file)

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 6 | signature `89 33 50 0D 0A 1A` | `0x89` catches 7-bit transfer, `\r\n` catches line-ending conversion, `0x1A` stops DOS `type` |
| 6 | 1 | format major = 2 to 7 | readers refuse a higher major ("made by a newer 3P version"); 3 / 4 = the file uses the additions of section 8 / 9; 5 = Turbo stream (section 10); 6 / 7 = sections 11 / 12 |
| 7 | 1 | format minor = 0 | additive changes only; readers accept any minor of a known major |
| 8 | 1 | codec | 1 = core (Fast `-f`, Max `-m`, Balanced `-z0`), 2 = Turbo (`-z`, `-z1`), 3 = Turbo stream (major 5 only) |
| 9 | 1 | flags = 0 | reserved; readers refuse non-zero bits they do not know |
| 10 | 4 | CRC-32 of bytes 0–9 | |

Format 1 files have no outer header. They start with the byte `0xB8` (core) or the 4 bytes `3PTZ` + `01` (Turbo).
Older versions (`0xB3`–`0xB7`) are not read by this engine. Separate legacy decoders handle them.

## 2. Codec 1: core

```
outer header (codec = 1)
core header                       (variable length, starts with 0xB8)
u32  CRC-32 of the core header    (format 2 only)
frame 1 .. frame N
```

### 2.1 Core header
| Field | Encoding |
|---|---|
| tag | `0xB8` |
| name | varint length (1–1000), then UTF-8 bytes of the original file name |
| original size | varint |
| table byte | bits 0–4: coder (1 = Fast LZ+rANS, 2 = Balanced Turbo-LZ segments, 16–22 = Max model size), bits 5–7: segment-size code |
| kind | u8 (below) + kind-specific fields |

Segment size by code: 0 = 8 MiB, 1 = 4 MiB, 2 = 2 MiB, 3 = 1 MiB, 4 = 512 KiB, 5 = 256 KiB, 6 = 16 MiB, 7 = 32 MiB.

| kind | Meaning | Fields |
|---|---|---|
| 0 | plain | none |
| 1 | fixed-size records / image rows | varint stride, u8 bytes per pixel |
| 2 | PCM audio | varint data offset, varint data length, u8 channels, u8 sample width |
| 3 / 7 | long-range duplicates (7 = plus executable filter u8) | varint count, u32 whole-file CRC-32, count × (varint gap, varint length, varint distance) |
| 4 | 2-D grid | varint stride, u8 width, u8 mode |
| 5 | MT19937 generated data | 2496-byte generator state, u32 file CRC-32, u8 tail length (0–3), tail |
| 6 | executable filter | u8 filter |
| 8 | baseline JPEG (whole file) | u32 file CRC-32, varint payload length, JPEG-model payload |
| 10 | duplicates, entropy-coded records | varint count, u32 file CRC-32, three rANS streams (gaps, lengths, distances), each varint length + bytes |
| 11 | byte-plane shuffle + delta | u8 stride |
| 12 | deflate streams stored inflated | u32 file CRC-32, varint inflated total, varint stream count, varint table size, u8 table coded, varint stride, u8 bpp, u8 pixel flag, varint phase, varint table length, table |
| 13 | embedded JPEGs in a container | u32 file CRC-32, varint gap total, varint count, count × (varint gap, varint original length, varint payload length, payload) |

The **core header CRC** (format 2) covers every byte from the `0xB8` tag to the end of the kind fields. This includes
the JPEG payload, the duplicate records and the deflate tables, so damage there is reported before any decoding.

### 2.2 Frames (one per segment)
The data stream is the original file (kinds 0, 1, 2, 4, 6, 11). For kind 3/7/10 it is the literal (non-duplicate) bytes, for kind 12 the inflated stream, and for kind 13 the bytes between JPEGs. It is cut into segments of the size given by the segment code. The last segment may be shorter. Kinds 5 and 8 have no frames.

```
varint  v = payloadLength << 3 | code << 1 | modeled
u32     CRC-32 of the segment's decoded bytes   <- the per-block checksum
bytes   payload (payloadLength bytes; when modeled = 0 the segment is stored raw and payloadLength = segment length)
```
Segments are independent: any segment can be decoded alone, so compression and decompression run in parallel.
A reader must check each segment's CRC-32 and report a damaged segment by its number and byte range.
Kinds with a whole-file CRC-32 (3, 5, 7, 8, 10, 12, 13) must also check it after rebuilding the file.

## 3. Codec 2: Turbo

```
outer header (codec = 2)
varint  name length (1–1000), name (UTF-8)
u64     checksum64 of the whole original file (turbo3p.hpp: checksum)
u32     CRC-32 of the bytes from the name length through checksum64   (format 2)
stream:
  "P3T"  u8 (chunk log2 = 20) | 0x80 when chunk checksums are present (always in format 2)
  varint original size
  per 1 MiB chunk:
    u8   mode: 0 = stored, 1 = LZ v1, 2 = LZ v2
    varint payload length        (modes 1 and 2; a stored chunk's length is the chunk size)
    u32  chunk checksum of the decoded chunk                            <- per-block checksum
    payload
```
Chunk checksum (turbo3p.hpp `chunk_sum`): `h = checksum64(chunk) XOR ((index + 1) * 0x9E3779B97F4A7C15)`, `h *= 0xBF58476D1CE4E5B9`, value = `low32(h) XOR high32(h)`.
`index` is the 0-based chunk number, so swapped or repeated chunks fail too. Because every chunk, the chunk count and the
total size are checked, a format-2 reader may skip the whole-file checksum64. 3P checks it only with `--verify`.
Chunks are independent and decode in parallel. Format 1 Turbo files are `"3PTZ" 01`, name, checksum64, then
a stream whose byte 3 has no `0x80` flag and no chunk checksums.

## 4. Reader requirements
- **Resource limits.** Never allocate or write more than the caller allows. `Options::maxOutputBytes` refuses a file whose declared size is larger, with `Status::LimitExceeded`. Every count and length is checked against the bytes actually left in the file before it is used.
- **Errors.** Any malformed input must end with a clear error and no output file: `BadFormat` (not a .3p file, or a newer format), `Corrupt` (checksum failure or undecodable data, naming the block and its byte range), `LimitExceeded`, `IoError`. It must never crash or hang. The decoder is fuzzed with AddressSanitizer and UndefinedBehaviorSanitizer.
- **Atomic output.** The restored file is written as `<name>.tmp` and renamed only after every checksum has passed.

## 5. Determinism (writers)
Since 18.41, the same input and settings give byte-identical .3p files on every thread count, OS, CPU and compiler.
Deduplicating storage and reproducible backups rely on this. The reference encoder keeps it by following these rules:
- Segmentation depends only on the data and the mode, never on the thread count or the machine.
- Encoder decisions use integer arithmetic only. `p3turbo::log2_q32` is a bit-exact fixed-point log2, and no libm function or floating-point accumulation feeds a decision.
- Every sort used for a decision has a total order: explicit tie-breaks, or a stable sort.
- Threads only change which core does a segment, never what is written.
This is checked against 228 reference outputs on Linux, macOS and Windows.

## 6. Versioning rules
- Any change to what a reader must understand bumps the **major** version. Writers of a new major still write files that older readers refuse cleanly, through the major-version check.
- Additions that older readers can ignore safely bump the **minor** version. Examples: a new optional field placed after all existing fields, or a flag that only marks extra checking.
- The codec bitstream inside blocks may change only together with a format bump.

## 7. Overhead of format 2 versus format 1
- Core: +18 bytes per file (14-byte outer header, 4-byte header CRC).
- Turbo: +13 bytes per file (14-byte header + 4-byte header CRC, minus the 5-byte `3PTZ 01`), plus 4 bytes per 1 MiB chunk.

## 8. Format 3.0 additions (3P 18.43)
Format 3 changes nothing in the headers. It adds block kinds that a 2.0 reader would misread, so the major version goes up
(section 6) and 18.40–18.42 refuse such files with "made by a newer 3P version". A writer uses major 3 only when a file
contains one of these kinds.

**Core frames.** In format 2.0 a frame with `modeled = 0` is always stored raw with `code = 0`. In format 3, a frame with
`modeled = 0` and `code != 0` is one of:

| code | kind | payload |
|---|---|---|
| 1 | split (Fast and Balanced files only) | `varint innerLength`, bitmap of `ceil(n / 8)` bytes for the `n = ceil(segment / 65536)` sub-blocks (bit i = byte i/8, bit i%8; 1 = stored raw; unused high bits 0; at least one bit set and one clear), the inner payload, then the raw sub-blocks in order. The inner payload is the file's own codec applied to the concatenation of the sub-blocks whose bit is clear. |
| 2 | alt (Max files only) | the segment coded with the Fast codec (LZ + rANS, coder 1) instead of the Max model |
| 3 | reserved in formats 3-6 (refuse); LPC audio frame in format 7 (section 12) | |

Split and alt frames are only written for segments without an audio code and, for split, without image or record hints. The
writer keeps them only when strictly smaller than the normal payload. The segment CRC-32 is unchanged (decoded bytes).

**Turbo chunks.** A new chunk mode 3 = "same bytes as an earlier chunk":

```
u8      mode = 3
varint  back (>= 1): the chunk index minus the index of the source chunk
u32     chunk checksum (as for every chunk; computed with this chunk's own index)
        (no payload)
```
Both chunks must be full size (1 MiB) and the source must not itself be mode 3.

**Writer rule (18.43).** Non-deduplicated core files compressed beyond 4096:1 (e.g. long runs of zeros) are also written as
format 3, because 18.40–18.42 wrongly refuse them as damaged; this way they get the "newer version" message instead.

## 9. Format 4.0 additions (3P 18.44)
Format 4 is format 3 plus the three additions below; readers must understand them, so the major goes up again. 18.44 writes
major 4 only for files that use one of them (format 3 or 2 otherwise). 18.40–18.43 refuse format 4 with "made by a newer
3P version" (tested with 18.43: exit code 4).

**Turbo long-range wrapper.** A Turbo body may start with `"P3D" 01` instead of `"P3T"`:

```
"P3D" 01 | varint total | per 1 MiB chunk of the original:
  u8 kind: 0 = plain | 1 = long repeats cut out
  kind 1: varint records (>= 1), records x (varint gap, varint len, varint dist), varint literal bytes
          (gap = literal bytes before the copy, inside this chunk; copy len bytes from dist back in the restored output)
  Turbo chunk body for the chunk (kind 0) or for its literal bytes (kind 1; absent if there are none):
          u8 mode (0 raw, 1/2 LZ), varint length if mode 1/2, payload
  u32 chunk checksum of the restored chunk (p3turbo::chunk_sum with the chunk index)
```
Copies may reach any earlier byte of the file; a reader fills chunks of kind 1 in order after decoding all chunk bodies.
The whole-file checksum64 is always checked for such files.

**Record transform (core header kind 14).** `varint R` (3–4096), then `ceil(R / 8)` bytes of per-column delta flags (bit k
of byte k/8; unused high bits 0). Each block of L bytes: the first `floor(L / R) * R` bytes are stored column by column
(column k = bytes k, k+R, k+2R ...); a column with its flag set holds the byte-wise difference from the previous record
(the first record's byte is stored as is). The remaining `L mod R` bytes stay in place. Only for Fast and Balanced files.

**Deflate recipes (kind 12, strategy 5).** The first byte of a recipe holds the predictor settings: bits 0–3 level
(1–9; v18.44 adds 10 = Huffman-only, 11 = RLE), bit 4 TOO_FAR, bits 5–6 (v18.44) hash mode: 0 = the original predictor,
1 / 2 = zlib's 3-byte hash with 15 / 16 bits and zlib's chain and fast-level insertion rules, 3 = zlib-ng's 4-byte
multiplicative hash. Bit 7 must be 0. A recipe with a non-zero mode or level above 9 makes the file format 4.

## 10. Format 5.0: Turbo stream (3P 18.46)
Formats 2–4 put the original size (and, for Turbo, the whole-file checksum) in the header, so a writer has to know them
before the first byte. A **Turbo stream** is written and read strictly in order, so it can go through a pipe or a
socket with bounded memory, and its long-range copies use a sliding history window, so they work on input of any size.
It uses the outer header with **major 5** and **codec 3**; 18.40–18.45 refuse it with "made by a newer 3P version" (exit 4).
18.46 writes it for Turbo modes when the input is a stream (standard input, the C library's memory and callback
functions) and for `-z` files larger than the long-range cap (1 GiB, less under a memory limit). Every other file is
written exactly as by 18.45.

```
outer header (14 bytes, major 5, codec 3)
"P3S" 01 | u8 flags = 0 | u8 chunk log = 20 | u8 history log H (0 = no copies, else 16..34: copies reach <= 2^H bytes back)
| varint name length (1..1000) | name (UTF-8) | u32 CRC-32 of the bytes from "P3S" to the end of the name
chunks, in order; each covers the next L bytes of the original (every chunk but the last has L = 2^chunk log):
  u8 kind: 0 = plain | 1 = with copy records | 0xFF = end of chunks
  varint L (1 .. 2^chunk log)
  kind 1: varint records (>= 1), records x (varint gap, varint len, varint dist), varint literal bytes
          gap = literal bytes before the copy inside this chunk; copy len bytes from dist back (1 <= dist <= 2^H)
  Turbo chunk body of the chunk (kind 0) or of its literal bytes (kind 1; absent if there are none):
          u8 mode (0 raw, 1/2 LZ), varint length if mode 1/2, payload
  u32 chunk checksum: p3turbo::chunk_sum of the restored chunk with its index (0, 1, 2 ...)
trailer (24 bytes): u64 original size | u64 checksum64 of the original (p3turbo::checksum seeded with 0, i.e. TurboSum(0))
                    | "P3SE" | u32 CRC-32 of the previous 20 bytes
```

Reader rules: no byte may follow the trailer; the trailer's size and checksum must match what was restored; a copy may
not reach before the start of the file. A reader needs about 1.5 x 2^H bytes for history plus a few 1 MiB chunks; a
reader with a memory limit refuses a stream whose H does not fit (`LimitExceeded`) before decoding anything. Because the
trailer has a fixed size, the original size and name of a stored stream can be read from its first and last bytes
(`3p i`, `p3_get_content_size`).

Writer rules (18.46): H = 28 (256 MiB) for `-z`, smaller under a memory limit, 0 for `-z1` or with `--no-dedup`. Copies
are found by a 64-byte gear hash and never cross a 16 MiB boundary of the original, and windows are whole 16 MiB
segments, so the output is the same for every thread count. (Only a memory limit below about 64 MB, which forces smaller
windows, changes it.)

## 11. Format 6.0: multi-scan JPEG payloads (3P 18.47)
Format 6 is format 4 plus one payload layout; 18.40-18.46 refuse it with "made by a newer 3P version" (exit 4). 18.47
writes major 6 only for files whose JPEG payload (core header kind 8, or an entry of kind 13) uses it.

A JPEG-model payload whose first byte is `0` is a **multi-scan** payload (progressive, or sequential with several
scans; Huffman coding only). The single-scan payload of earlier versions never starts with `0` (its first varint is
the header length, at least 2).

```
u8      0
u8      1                          (layout version)
varint  blobLen                    (length of the file with every scan's entropy-coded data removed)
varint  blobCodedLen
bytes   blob, coded as one core segment with the Max context-mixing model (model size code 20)
bytes   coefficients, coded with the JPEG context model (same model as baseline JPEGs)
```
The reader parses the blob (all markers, tables and scan headers in order, then EOI), decodes the coefficients, and
re-encodes each scan by the libjpeg rules (jchuff / jcphuff: EOB runs, refinement bit buffers flushed at 937 bits or
an EOB run of 0x7FFF, ZRL only while k <= EOB, 1-padding, restart markers) between the blob's pieces. The writer
keeps the payload only if this rebuild is byte-exact; otherwise the file is coded as before. Arithmetic-coded JPEGs
(SOF9-15), lossless JPEG (SOF3) and DNL markers are not modelled.

## 12. Format 7.0: LPC audio frames (3P 18.48)
Format 7 is format 6 plus one core frame kind; 18.40-18.47 refuse it with "made by a newer 3P version" (exit 4). 18.48
writes major 7 only for files that contain such a frame.

**Frame kind 3 (modeled = 0, code = 3): LPC audio.** Valid in Fast, Balanced and Max files whose core header has kind 2
(PCM audio) with 16-bit samples and 1 or 2 channels. The audio region of the segment is computed exactly as for audio
code 1 (whole frames of the data chunk inside the segment) and must hold at least 64 frames.

```
if the segment has bytes outside the audio region:
  varint  codedLen (0 = stored raw)
  bytes   codedLen bytes: those bytes coded as one Balanced segment (p3turbo, plain hint); or, if codedLen = 0,
          the bytes themselves (their count is known)
p3lpc payload for the region's frames:
  varint  frames (must equal the region's frame count) | u8 channels (must match the header)
  varint  headerBytes | block header bit stream
  per channel slot (1 or 2): varint context mask (bits 0..15) | a frequency table for each context in the mask
          | varint ransBytes | rANS words (two interleaved states, 16-bit renormalisation, 2 bytes of padding)
          | varint rawBytes | raw bit stream (LSB first)
```
Blocks are 4096 frames (the last may be shorter). The header bit stream (LSB first) holds, for each run of blocks that
share them: stereo mode (2 bits: 0 L/R, 1 L/S, 2 R/S, 3 M/S with S = L - R and M = (L + R) >> 1), then per channel
slot an LPC order (6 bits, 0..32) and, if non-zero, precision - 1 (4 bits), shift (5 bits) and the signed
coefficients (precision bits each), then the Elias-gamma code of the number of blocks in the run (at least 1). Prediction is `(sum c[j] * x[n-1-j]) >> shift` in 32-bit wrap-around arithmetic; filter history and the
adaptive scale state continue across blocks within the frame and start at zero in each frame. A residual u (zigzag)
is coded as the symbol for `u >> kq` (values 0..23 directly, larger values as a bit-length class 24..51 followed by
the value's low bits in the raw stream), then the low kq bits raw; kq and the table context (16 per slot) come from
the running mean of u two samples back. A frequency table is a varint count of listed symbols (1..52), then their
frequencies (varints); they must add up to exactly 2048 (11-bit precision).

The writer tries the LPC frame for every eligible segment and keeps it only when it is strictly smaller than the
mode's own frame for that segment. Its analysis is integer or plain IEEE double without fused operations, so the
output is the same on every platform (section 5). The segment CRC-32 covers the decoded bytes as usual.
