# zip-release-safety-auditor

Created and owned by Shoukhin.

Inspect ZIP member metadata for unsafe paths, collisions, special files and suspicious size limits without extracting.

## Usage (Python 3.10+)

```sh
python tool.py release.zip
python -m unittest -v
```

Read-only inspection of ZIP central-directory metadata; no extraction or decompression occurs. Flags traversal, absolute/drive paths, backslashes, empty path components, control characters, Windows reserved names and trailing dots/spaces, duplicate or case/Unicode-normalization collisions, file-directory conflicts, Unix symlinks/special files, encrypted members, and configurable declared size and compression-ratio thresholds. File names are deliberately omitted from diagnostics; member index is one-based. Does not verify actual decompressed sizes, CRCs, malicious contents, signatures or extraction behavior. A clean report is not proof that an archive is safe. Use appropriate resource limits when opening untrusted archives; Python zipfile loads central-directory metadata into memory. Exit 0 clean, 1 findings, 2 invalid archive or arguments.

## License
MIT. See LICENSE.
