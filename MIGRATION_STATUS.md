# APFS Common V2 implementation and qualification — 22 November 2026

## Authoritative production interface

The only installed filesystem provider is `/System/Filesystems/APFS.so`,
exporting `infiltrator_filesystem_api_v2`. Its hosted read-only Common V2
CORE implementation provides PROBE, MOUNT/UNMOUNT, STAT, LIST and READ,
and the hosted VOLUME group provides QUERY, LABEL_GET and FORMAT.
The current hosted descriptor additionally exposes METADATA GET_MODE and
DEFRAG MAP; relocation and general mutation are not advertised. File contents and directories are read
through `native/apfs_v2_reader.c`; hosted mounting also checks the source-owned
checkpoint/spaceman summary in `native/apfs_native.c`.

The same portable APFS reader and probe are compiled into a no-import,
freestanding ELF by `module/firmware`, embedded byte-for-byte into the
canonical hosted carrier as `.infiltrator_boot`. The firmware descriptor
uses the Common V2 CORE group with read-only session handles, not Linux VFS,
FUSE, a Linux kernel filesystem module or an independent substitute decoder.

### Actually supported APFS layout

The current firmware/host reader explicitly restricts itself to a
checksum-valid, clean, unencrypted, single-volume checkpoint with supported
flat root/leaf object-map and filesystem-catalogue B-trees. Path resolution
uses native catalogue directory and inode keys; regular-file contents use
on-disk extent records. Unsupported tree heights, encryption, snapshots,
clones, compression, sparse/unmapped streams and unsupported features must
fail closed. This is **not** comprehensive APFS coverage and must not be
promoted by loosening a checksum, inventing a file, or replacing the reader
with a Linux filesystem driver.

Source-owned catalogue corruption checks reject repeated exact parent/name
directory keys and repeated inode keys, including conflicting records that
still carry a valid APFS object checksum. The same reader is built into both
runtime profiles. The independent `tests/test_apfs_v2_namespace.c` exercises
its real Common V2 entry point with clean, deliberately malformed, and
checksummed duplicate-key images, file/directory traversal, I/O failure
propagation, rejection of unqualified writes, unmount-handle invalidation
and no host-write callbacks.

## Qualification boundaries

- Hosted and freestanding compilation, the exact embedded ELF byte comparison
  and disposable Common V2 image tests are separate gates. The hosted module
  and its native RUN/portable DEB are checked as installed carriers.
- The current workflow additionally probes independently formatted APFS
  containers, but the deliberately restricted flat-catalogue namespace test
  does **not** establish support for arbitrary real-world APFS datasets.
- At the historical 22 November 2026 qualification checkpoint no production
  BOOT V2 validator result existed. Current integration requires separate evidence. An earlier validator report must not be
  relabelled as current V2 acceptance.
- A disposable OVMF boot reading the actual kernel and initramfs via the
  packaged APFS.so has not been qualified. No firmware-compatible release
  designation follows from a successful test compile.
- No general writable mounting, namespace mutation, recovery or filesystem-specific `.ko`
  substitution is claimed. The separate hosted FORMAT callback requires an exclusive writable host and is qualified only for its tested layout. Historical workers and fixture APIs are
  non-installed, test-only source; no V1 runtime ABI is exported.

### Historical qualification checkpoint — 22 November 2026

The 22 November duplicate-key repairs are committed to `main` in
`530b711`, `2b85b7a`, `7756b3d` and `654865c`. Their GitHub Actions
completion was required before publishing that revision. Consult current repository workflows and immutable release records for subsequent qualification. No BOOT repository, physical disk, ESP or firmware settings
were modified.
