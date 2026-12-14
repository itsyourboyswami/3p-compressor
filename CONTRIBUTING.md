# Contributing

Thanks for your interest in 3P Compressor.

3P Compressor is **proprietary software** (see [LICENSE](LICENSE)), so the rules for contributing are a little
different from an open-source project.

## 🐞 Bug reports: always welcome
Open an [issue](../../issues/new/choose) and include:
- the 3P version (`p3cli --version`) and your OS
- the exact command or API call you ran and the mode (`-z1`, `-z`, `-f`, `-z0`, `-m`)
- the exit code / status code and the error message
- if you can, a small file that shows the problem

A file that **does not restore byte-exact** is the most serious kind of bug. Please mark it clearly.

## 💡 Feature ideas
Open an issue with the *Feature request* template. Explain the use case and the kind of data involved.

## 🔀 Pull requests
Code contributions can only be accepted after you sign a short contributor agreement that assigns the rights to
the author. Please open an issue first and wait for a reply before you write code.

## Style
- C++17, header-only engine in `engine/`, no third-party dependencies.
- Every change must keep the round-trip guarantee. Run the CI round-trip check (see `.github/workflows/ci.yml`)
  locally before you submit.
- Never change how an existing `.3p` format version is read. New features get a new format major (see `docs/FORMAT.md`).
