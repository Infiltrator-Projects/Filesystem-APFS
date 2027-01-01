# Filesystem-APFS

## Offline engineering handbook

The [APFS handbook](docs/APFS.pdf) explores **Checkpoints and object maps**. Its 37 pages include a worked image, annotated source, field tables, I/O traces, recovery exercises and a linked index.

The lab pins the provider source at [77e65160eb61](https://github.com/Infiltrator-Projects/Filesystem-APFS/tree/77e65160eb61c0f52811b1d6f2272ec1f5861d01). It exercises the stated geometry. The project’s qualification limits still apply.

Save the original PDF and extract the attached `workshop.zip`. With the Linux development tools listed in the lab, run these commands from the checkout root using a fresh study directory.

```sh
mkdir study
pdfdetach -save 1 -o study/workshop.zip docs/APFS.pdf
cd study
unzip -q workshop.zip
sh run.sh
python3 construct.py empty
python3 construct.py example
cmp example.img specimen.img
```

The Python constructors use the recorded sector placements for this example. The separate compiled exercise calculates the layout through the formatter. Both work on new regular files without network access. See `START.txt` and `ORIGIN` in the attachment for prerequisites and source revisions.

## Mandatory original operating-system compatibility

**Modern implementation; original filesystem behaviour; complete native compatibility.** This is a binding engineering requirement for this provider, not a claim that qualification is already complete.

- The authoritative target is the original on-disk format and the original operating system(s) for each supported historical version and variant. Use original specifications, manuals, reference implementations and observed original-system behaviour; a modern driver or utility is an independent oracle, not a substitute for the original system.
- Media created or modified by the Common V2 provider must be recognised and usable by the original system, and original-system media must be usable by the provider. Verify bidirectional creation, reading, writing, modification, remounting and native checking/repair wherever applicable. For non-file formats, apply the equivalent native lifecycle and semantics.
- Preserve native signatures, structures, allocation rules, metadata, names, limits, feature flags, ordering, recovery semantics and variant boundaries. Implement every applicable original feature; do not invent unsupported features or silently substitute another format. Default to the original-compatible profile; later legitimate native variants must be explicitly selected where necessary.
- Better algorithms, caching, memory management, indexing, allocation and defragmentation are encouraged only when their externally observable behaviour and resulting media remain fully compatible. No private on-disk journals, reserved-field markers, proprietary extensions or modernised format semantics. Do not consume reserved space contrary to original rules.
- The production implementation remains the canonical Common V2 shared object; no kernel VFS/FUSE, external formatter or alternate production engine may substitute for it. External implementations may be used as independent test oracles only.
- Qualification must include original-system interoperability on genuine hardware or an authentic original OS running in emulation/virtualisation, including both media origins, native limits and variants, and applicable native recovery/maintenance. Record OS/version, geometry, exact source revision, operations, evidence and limitations. Modern-tool exchange, internal tests, packaging, and publication are separate evidence; none alone establishes original-system parity. Never weaken tests or report unsupported operations as successful.
- Treat any discovered incompatibility as a defect, even after a stable release. Keep implementation completion, original-system interoperability and release status distinct; explicitly record unverified scope and do not claim full compatibility before it is demonstrated.


## 1. Purpose and format scope

Apple File System, with container and volume object structures. This repository owns the format-specific implementation of `APFS.so` for InfiltratorOS.

## 2. On-disk architecture and invariants

NX superblocks, checkpoint descriptors, object maps, space manager and catalogue data govern container interpretation. Validate object flags, object identity, geometry and Fletcher checksums. Object-map duplicate keys and values overlapping the B-tree footer are rejected.

## 3. Common V2 implementation and capabilities

The production module exposes the full Common V2 CORE, volume format, query, label read, check, primary-copy repair and sync, mode readback, allocation reporting, extent mapping and relocation. Both the single-leaf and indexed catalogues use the same file reader. All production I/O goes through the host. Foreign media that pass the original bounded analyser remain read-only.

## 4. Integrity, mutation, allocation and recovery

The reader understands macOS directory hashes, canonical decomposition, and full Unicode 9 case folding for case-insensitive catalogues. The compiled data comes from the pinned Unicode 9 files listed in [the offline generator](tools/apfs_unicode.py). It requires no host Unicode service. See [the Unicode notice](UNICODE-NOTICE.txt).

The writer accepts only the verified single-device, one-volume, case-sensitive, unencrypted profile. It requires an exclusive durable host and compares the reconstructed current checkpoint against all its native metadata, including object maps, catalogue and extent-reference trees, CIB, space manager and allocation bitmaps. The 4096-byte block layout sizes the space manager, CIB list, and internal bitmap ring from the device. The writer handles the direct CIB address array in one space-manager block. Multi-block space managers and chunk address blocks remain outside this layout. The writer handles nested directories, cross-directory moves, and UTF-8 components up to 255 bytes. It derives file size from the volume and accounts for file and extent records across the checkpoint's catalogue leaves. Available space, the two-level metadata trees, and the copy-on-write allocation requirements bound writes and relocation. The layout still supports only the documented checkpoint geometry.

New data, a disjoint set of metadata objects and the new checkpoint descriptor are made durable before the block-zero copy is refreshed. The repair operation refreshes a stale block-zero copy only after validating the new checkpoint. The fault tests target four ordered flush points under each policy. They do not cover torn sectors or storage that falsely acknowledges flushes. Snapshots, encryption, arbitrary foreign-media updates, general tree repair and original Apple OS interchange are unqualified.

The package workflow runs the actual Defragmenter worker against the extracted module, checks populated images with apfsck and exercises process interruption and subsequent recovery. The independent tools are test-only.

## 5. Build, installation and release

The target installation is `/System/Libraries/Filesystems/APFS.so` and `/System/Resources/Manuals/Filesystems/APFS.pdf`. The project release policy is a portable amd64 DEB and a CPU-native source-first RUN, with GitHub's automatic source archive; do not treat this policy statement as verification of the current installer payload. The release workflow is the authoritative executable build and package specification. Historical adapters and test artifacts are not additional production filesystem authorities.

## 6. Qualification and limitations

[Recorded qualification workflow](https://github.com/Infiltrator-Projects/Filesystem-APFS/actions/runs/45526913001) · [Current workflows](https://github.com/Infiltrator-Projects/Filesystem-APFS/actions?query=branch%3Amain). A successful workflow establishes the tested scope only, not complete original-format parity, physical-media crash safety, or production BOOT/kernel integration. Use disposable images for destructive qualification.

## 7. Technical references and provenance

- [Provider implementation](module/apfs_v2_probe.c)
- [Native design or source provenance](native/filesystems/apfs/DESIGN.md)
- [Migration and source history](MIGRATION_STATUS.md)
- [Earlier compact edition drawing source](docs/APFS.pdfstreams) and [PDF](docs/APFS.pdf)
- [Project philosophy](docs/PHILOSOPHY.md)
- [Common ABI](https://github.com/Infiltrator-Projects/Libraries)

The original-format reference and historical migration notes describe different evidence from the current production provider. When descriptions disagree, the current exported descriptor, implementation, executable tests and exact-revision release evidence take precedence.

The [engineering reference](docs/APFS-TECHNICAL-REFERENCE.md) adds field-level original-format guidance. The PDF and editable reference contain one integrated manual.
