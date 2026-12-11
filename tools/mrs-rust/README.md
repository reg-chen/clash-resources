# Public MRS Linux builder

The Linux executable shares the domain, IPv4, source, provenance, merge and report implementations with the Windows toolkit. It does not link the GUI, Windows adapters or provider generators. The public adapter keeps immutable upstream Git revisions and source snapshots, the schema-2 provenance manifest, the iOS anti-AD output and CDN verification. Current profile declarations are validated, not rewritten.

The existing public updater remains active until the new Linux binary passes offline parity on all five current MRS files. No recurring build step is added to the MRS update action. The builder build action compiles and tests independently; its artifact is the first candidate for the repository's stable executable.
