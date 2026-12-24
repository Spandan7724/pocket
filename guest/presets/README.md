Build script for the base layer (V30). `pocket pull base` boots a builder VM on the Ubuntu
26.04 OCI image, runs `base.sh` as root with egress through the pocket proxy, removes what
belongs to this machine (the pocket CA, ids), exports the root filesystem as a tarball and
builds the erofs image. The image key hashes the script, so editing it rebuilds the image.

Agents are not in it: `crates/pocketd/src/tools.rs` installs the chosen ones into the tools
layer, with the helpers in `guest/tools`.
