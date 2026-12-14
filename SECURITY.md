# Security policy

## Supported versions
Only the latest release receives fixes.

## Reporting a problem
Please **do not** open a public issue for security problems (for example a crafted `.3p` file that crashes the
decoder, reads out of bounds, or uses unlimited memory).

Report it privately instead:
- GitHub: **Security → Report a vulnerability** on this repository, or
- email: thisispankajkc@gmail.com

Include the version, your platform, and a sample file if you can. You will get a reply within 7 days.

Tip: when you decompress files you do not trust, use `--max-output` and `--memory` (or `P3_PARAM_MAX_OUTPUT` /
`P3_PARAM_MEMORY_LIMIT` in libp3) to limit how much the restore may produce and use.
