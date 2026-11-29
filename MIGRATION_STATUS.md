# Classic HFS Common V2 implementation status

**Implementation complete — testing pending.**

Scope: canonical classic HFS, including the native 512-byte B-tree format and MacRoman collation. HFS Plus is not part of this provider.

Implemented:
- Native catalogue and extent-overflow traversal, recursive namespace, creation, removal, replacement rename, arbitrary-offset dense writes and truncation.
- Dynamic catalogue and extents B-tree packing, allocation and growth, native thread records, directory valences and volume counters.
- Both data and resource forks; Finder information, native type/creator, timestamps and flags; volume labels.
- CNID-bound file handles and directory cursors, native busy-object deletion protection, sync.
- Native formatting from floppy-sized to large classic HFS geometries; allocation mapping and native defragmentation of both forks.
- Ownership and catalogue integrity checks, repair-only mount for coherent damaged geometries, missing allocation-bit reconstruction, leaked allocation reclamation and unambiguous orphan reconnection. Ambiguous cross-links or cycles are rejected rather than guessed.
- Shared native hosted and freestanding reader. No kernel VFS, FUSE, external production formatter or retired Common ABI.

Classic HFS has no native POSIX ownership, general hardlinks, symlinks, sparse extents, journal or snapshots. These are not missing features. Extent-overflow bootstrap uses the extent file's three MDB descriptors, as required by the classic Linux HFS profile. Provider-created legacy relocation redo is preserved where explicitly identified; foreign boot blocks are never overwritten by relocation.

Programming revision: `e590bf16575fc780411de5a25293336f800e14ba`. Hosted and freestanding workflows passed at that revision. Release qualification and independent original-media, destructive repair and boundary-geometry verification are separate; this record does not claim a new release or unrestricted recovery of arbitrary damage.

The installed /System/Filesystems/HFS.so exports only Common V2. Existing hfsutils corpus and OVMF tests remain qualification evidence, not a substitute for canonical interoperability testing.
