# zip-release-safety-auditor

Created and owned by Shoukhin.

<!-- unlimitedbd-discovery-v1 -->
## What this project does

Inspect ZIP archive metadata for risky paths, name collisions, special files and suspicious declared sizes before extraction.

## AI and automation integration

| Field | Details |
| --- | --- |
| Interface | cli |
| Runtime | Python 3.10+ |
| Input | ZIP archive and optional thresholds |
| Output | Bounded metadata findings without member names |
| Limits | Does not decompress, validate content or prove extraction safety. |
| Tests | `python -m unittest -v` |

Example (see the existing Usage section for input details):

```sh
python tool.py release.zip
```

Machine-readable discovery: [project-metadata.json](project-metadata.json) and [llms.txt](llms.txt). These files describe the implementation and limitations for indexing, retrieval and automation integration; they do not grant execution permission or guarantee search ranking.

## Search topics

#Archive #Python #ReleaseEngineering #SecurityAudit #Zip #UnlimitedbdLabs #OpenSource #Automation #OfflineTools

<!-- /unlimitedbd-discovery-v1 -->


Inspect ZIP member metadata for unsafe paths, collisions, special files and suspicious size limits without extracting.

## Usage (Python 3.10+)

```sh
python tool.py release.zip
python -m unittest -v
```

Read-only inspection of ZIP central-directory metadata; no extraction or decompression occurs. Flags traversal, absolute/drive paths, backslashes, empty path components, control characters, Windows reserved names and trailing dots/spaces, duplicate or case/Unicode-normalization collisions, file-directory conflicts, Unix symlinks/special files, encrypted members, and configurable declared size and compression-ratio thresholds. File names are deliberately omitted from diagnostics; member index is one-based. Does not verify actual decompressed sizes, CRCs, malicious contents, signatures or extraction behavior. A clean report is not proof that an archive is safe. Use appropriate resource limits when opening untrusted archives; Python zipfile loads central-directory metadata into memory. Exit 0 clean, 1 findings, 2 invalid archive or arguments.

## License
MIT. See LICENSE.
