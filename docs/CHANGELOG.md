# Changelog

## 18.48.1
- Fix: on Windows, compressing or restoring could fail at the very end with "cannot finalize the output file" when
  an antivirus scanner, search indexing or OneDrive / Dropbox briefly opened the new file. 3P now waits and retries
  the final rename for up to about 3 seconds. Output files are unchanged (still format 7).

## 18.48.0
- WAV audio (16-bit, mono or stereo): new lossless LPC codec in Fast, Balanced and Max. Smaller than FLAC -8 and
  restores at roughly 150 MB/s (Fast mode used to restore WAV at about 20 MB/s). It is used only where it is smaller.
- Faster checksums (CRC-32 with the CPU's carry-less multiply when available): faster in every mode, same values.
- Files that use the new audio frames are format 7; older 3P versions refuse them with a clear "please update" message.

## 18.47.0
- Progressive JPEG photos are now recompressed like baseline ones (about 23 % smaller, bit-exact restore).
- Progressive JPEGs inside other files are found and recompressed too. Such files are format 6.

## 18.46.0
- Turbo streaming format: compress and restore through pipes with bounded memory; long-range matching above 1 GiB.

Every version reads the files written by the earlier ones (format 1 to 7).
