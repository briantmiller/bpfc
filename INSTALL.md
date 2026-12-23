# Building and installing bpfc

- [Requirements](#requirements)
- [Building](#building)
- [Running from the source tree](#running-from-the-source-tree)
- [make install](#make-install)
- [RPM packages (RHEL 9/10)](#rpm-packages-rhel-910)
- [Debian packages (Debian, Ubuntu)](#debian-packages-debian-ubuntu)
- [Alpine packages](#alpine-packages)
- [Arch Linux packages](#arch-linux-packages)
- [OpenWrt](#openwrt)
- [Release packages (GitHub Actions)](#release-packages-github-actions)
- [Static binaries](#static-binaries)
- [After installing](#after-installing)
- [Containers](#containers)

## Requirements

**To build:** `gcc` (or another C compiler: `make CC=clang`), `make` and the kernel headers (`kernel-headers` on RHEL, `linux-headers` on Alpine). bpfc is plain C with no library dependencies besides libc, and builds against glibc and musl. It doesn't use LLVM, clang or libbpf.

**To build RPMs:** `rpm-build` and `systemd-rpm-macros`, plus `glibc-static` for a static build.

```bash
dnf install gcc make kernel-headers rpm-build systemd-rpm-macros
```

**To build .deb packages:** see [Debian packages](#debian-packages-debian-ubuntu).

**To run:**

| | |
| :--- | :--- |
| Packaged for | RHEL 9 and RHEL 10 (RPM); Debian 12+ and Ubuntu 22.04+ (.deb); Alpine (.apk); Arch Linux; OpenWrt (a feed package) |
| Kernel | 4.18 or later for TC programs (the RHEL 8 verifier). Some commands need newer kernels: `start-loop`/`loop` 5.3+; ring buffers (`ringbuf-map`, `log`) 5.8+ |
| XDP programs (`-d xdp`) | kernel 5.18+ or RHEL 9.2+ |
| Privileges | root, or `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` (`CAP_BPF` on newer kernels) |
| Maps | a bpffs mounted at `/sys/fs/bpf` (the default on RHEL), or another directory with `-m` |
| bpfc-programs tools | `bash` 4.4+, `gawk` and coreutils |
| bpfc-flowmon tools | `bpfc-flows`: `bash` 4.4+ and coreutils; `bpfc-flowmon-setup`: any POSIX `sh` |

If the kernel headers at build time are 5.16 or later (RHEL 9 backports this), `bpfc -I` also prints how many instructions the verifier processed (`verified=`), which the `verifier-budget` test uses. The Makefile detects this by itself.

## Building

```bash
make                # bpfc, bpfcd/bpfcd, bpfcd/bpfcctl, frontends/acl
make clean
```

| Variable | Default | Effect |
| :--- | :--- | :--- |
| `CC` | `gcc` | C compiler |
| `CFLAGS` | `-O2 -g` | compiler flags (warnings are added on top) |
| `LDFLAGS` | | linker flags |
| `STATIC` | `0` | `STATIC=1` links every binary statically ([below](#static-binaries)) |
| `VERSION`, `RELEASE` | from the Makefile | version and RPM release, e.g. `make rpm RELEASE=8` |

## Running from the source tree

No installation is needed to try bpfc: run `./bpfc` from the tree. The bpfc-programs tools also run in place. For example, `programs/dataplane/bpfc-dataplane-gen` finds `programs/dataplane/profiles/` next to it. Point them at your build with `--bpfc ./bpfc` or `BPFC_BIN=./bpfc` when bpfc isn't on your `PATH`.

## make install

```bash
make install                         # everything: bpfc, bpfcd, bpfcctl, frontends, docs, and the programs
make install-core                    # only what goes in the bpfc package
make install-container               # only what goes in bpfc-container
make install-programs                # only what goes in bpfc-programs (everything under programs/ but flowmon)
make install-flowmon                 # only what goes in bpfc-flowmon (programs/flowmon)
make install DESTDIR=/tmp/stage      # stage into a directory (for packaging)
make install PREFIX=/usr/local
```

| Variable | Default |
| :--- | :--- |
| `DESTDIR` | (empty) |
| `PREFIX` | `/usr` |
| `SBINDIR` | `$(PREFIX)/sbin` |
| `MANDIR` | `$(PREFIX)/share/man` |
| `DATADIR` | `$(PREFIX)/share` |
| `DOCDIR` | `$(PREFIX)/share/doc/bpfc` |
| `PROGRAMS_DOCDIR` | `$(PREFIX)/share/doc/bpfc-programs` |
| `FLOWMON_DOCDIR` | `$(PREFIX)/share/doc/bpfc-flowmon` |
| `CONTAINER_DOCDIR` | `$(PREFIX)/share/doc/bpfc-container` |
| `LIBEXECDIR` | `$(PREFIX)/libexec` |
| `SYSCONFDIR` | `/etc` |
| `UNITDIR` | `$(PREFIX)/lib/systemd/system` |
| `SYSUSERSDIR` | `$(PREFIX)/lib/sysusers.d` |
| `LOCALSTATEDIR` | `/var/lib` |

What goes where (with the defaults):

| Path | Contents |
| :--- | :--- |
| `/usr/sbin/bpfc`, `bpfcd`, `bpfcctl` | the compiler, the daemon and its status tool |
| `/usr/sbin/bpfcd-entrypoint` | runs bpfcd as a container's PID 1 |
| `/usr/libexec/bpfc/frontends/acl` | the Cisco IOS access-list frontend |
| `/etc/bpfc/bpfc.conf` | bpfcd's settings (`bpfc.conf(5)`) |
| `/etc/bpfc/interfaces.d/` | program files bpfcd keeps attached |
| `/etc/bpfc/netns/` | per-namespace settings and programs |
| `/etc/bpfc/include/` | include files (`include x.bpfc;`), e.g. `dedup-iface.bpfc` |
| `/etc/bpfc/frontends/`, `/etc/bpfc/acl.d/` | local frontends; shared ACL definitions (object groups) |
| `/var/lib/bpfc/interfaces.d/` | programs written through the REST API |
| `/usr/lib/systemd/system/bpfcd.service`, `bpfcd-netns@.service` | systemd units |
| `/usr/lib/sysusers.d/bpfc.conf` | the `bpfc` group (REST socket access) |
| `/usr/lib/sysusers.d/bpfc-flowmon.conf` | the `bpfc-view` group (reads flowmon's snapshots; bpfc-flowmon) |
| `/usr/share/man/man8/`, `man5/` | `bpfc(8)`, `bpfcd(8)`, `bpfcctl(8)`, `bpfc.conf(5)` |
| `/usr/share/vim/vimfiles/plugin/bpfc.vim` | Vim support for `.bpfc` files; `/usr/share/nvim/site/plugin/bpfc.vim` links to it for Neovim |
| `/usr/share/doc/bpfc/` | README, guides and `examples/` (`xdp`, `tc`, `flow`, `acl`, `interfaces.d`) |

With a `PREFIX` other than `/usr`, Vim may not look in `$(PREFIX)/share/vim/vimfiles`: copy `dist/vim/bpfc.vim` to `~/.vim/plugin/` instead.

`make install-programs` installs whatever `programs/` holds, one subfolder per program. Nothing has to be listed in the Makefile or the spec when a program is added. The exception is a program with a package of its own, listed in the Makefile's `SEPARATE_PROGRAMS` (flowmon, in `bpfc-flowmon`): `make install-<name>` installs it with the same rules, its documents straight in `/usr/share/doc/bpfc-<name>/`.

| In `programs/<name>/` | Installed to |
| :--- | :--- |
| executable files | `/usr/sbin/` |
| `profiles/*.profile` | `/usr/share/bpfc/<name>/profiles/`, with `/etc/bpfc/<name>/profiles.d/` created for local profiles |
| `share/*` | `/usr/share/bpfc/<name>/` (programs that files in `/etc/bpfc` include, as flowmon's) |
| `systemd/*` | `/usr/lib/systemd/system/` (units) |
| `sysusers.d/*.conf` | `/usr/lib/sysusers.d/` (groups) |
| `*.md` | `/usr/share/doc/bpfc-programs/<name>/` |
| `examples/` | `/usr/share/doc/bpfc-programs/<name>/examples/` |
| `include/*.bpfc` | `/etc/bpfc/include/` (configuration files) |

## RPM packages (RHEL 9/10)

```bash
make rpm                                      # binary and source RPMs in ./rpmbuild
make srpm                                     # the source RPM only
make dist                                     # the source tarball, bpfc-<version>.tar.gz
make rpm RPMBUILD_OPTS="--with static"        # statically linked binaries
make rpm RELEASE=8                            # another release number
```

`make rpm` prints the paths of the RPMs it built. There are four packages:

| Package | Contents | Requires |
| :--- | :--- | :--- |
| `bpfc` | bpfc, bpfcd, bpfcctl, the ACL frontend, the systemd units, man pages, docs and examples, Vim support | |
| `bpfc-container` | `bpfcd-entrypoint`, to run bpfcd as a container's PID 1 without systemd | `bpfc` of the same build |
| `bpfc-programs` | the included programs: dataplane, ECMP, linkcap, dedup, portscan-guard, with their status tools, profiles, include files, design notes and examples; recommends `bpfc-flowmon` | `bpfc` of the same build, `bash`, `gawk`, coreutils |
| `bpfc-flowmon` | flow monitoring, architecture-specific: flowmon and flowmon-dns in `/usr/share/bpfc/flowmon/`, `encap.bpfc`, `bpfc-flowmon-setup`, `bpfc-flows`, and `bpfc-flows-snapshot.service` (and `@<netns>`) with the `bpfc-view` group, for users who aren't root | `bpfc` of the same build, `bash`, coreutils |

```bash
dnf install ./rpmbuild/RPMS/*/bpfc-[0-9]*.rpm ./rpmbuild/RPMS/*/bpfc-programs-*.rpm ./rpmbuild/RPMS/*/bpfc-flowmon-*.rpm
```

flowmon was in `bpfc-programs` before 0.2.0. Upgrading brings in `bpfc-flowmon` (a weak dependency, which dnf installs by default), so programs that include `encap.bpfc` keep working.

Neither `bpfc` nor `bpfc-container` requires systemd. The unit files simply go unused in a container.

## Debian packages (Debian, Ubuntu)

```bash
apt install build-essential debhelper pkgconf systemd-dev   # Debian 12 / Ubuntu 22.04: systemd in place of systemd-dev
make deb                                       # binary and source packages in ./debbuild
make deb DEBBUILD_OPTS=-b                      # binary packages only
DEB_BUILD_PROFILES=pkg.bpfc.static make deb    # statically linked binaries
DEB_BUILD_OPTIONS=nocheck make deb             # skip the compile tests run during the build
```

`make deb` builds from the source tarball (`make dist`), as `make rpm` does, and prints the paths of the packages it built. The four packages match the RPMs: `bpfc` and `bpfc-flowmon` (architecture-specific), and `bpfc-container` and `bpfc-programs` (architecture `all`). `bpfc-programs` depends on `bpfc` of the same build and on `gawk`, and recommends `bpfc-flowmon`.

```bash
apt install ./debbuild/bpfc_*.deb ./debbuild/bpfc-programs_*.deb ./debbuild/bpfc-flowmon_*.deb   # apt resolves the dependencies
```

The packaging is in `debian/` and also builds with the usual Debian tools in an unpacked tree (`dpkg-buildpackage -us -uc -b`, `sbuild`, `pbuilder`). The version in `debian/changelog` must match `VERSION` in the Makefile: after changing `VERSION`, add a changelog entry (`dch -v <version>-1`), or `make deb` stops with a message saying so. The Debian revision (`-1`) is separate from the RPM `RELEASE`.

Differences from the RPMs, following Debian conventions:

- `bpfcd.service` isn't enabled on installation (`systemctl enable --now bpfcd`, as on RHEL). Once it's enabled, an upgrade restarts it, along with any running `bpfcd-netns@` instances. Programs are adopted when bpfc's version is unchanged, and recompiled with the new bpfc when it changed; the upgrade then runs `bpfcctl check`, which lists any program that failed or warned (see [Upgrading](#upgrading)).
- The `bpfc` group is created in `postinst` with `groupadd --system`. Removing or purging the package leaves the group, as is usual on Debian.
- Example programs under `/usr/share/doc` stay uncompressed, so they can be copied into `/etc/bpfc` as they are. The Markdown guides are compressed (`README.md.gz`).
- Purging removes the configuration files the packages installed (`bpfc.conf`, the include files), but not your own program files in `/etc/bpfc/interfaces.d`, nor programs written through the REST API in `/var/lib/bpfc`.

## Alpine packages

```bash
make apk                     # on Alpine (abuild), or in an Alpine container with podman/docker
make apk APK_STATIC=1        # statically linked against musl
make apk ALPINE_IMAGE=docker.io/library/alpine:3.21
```

On Alpine itself, `make apk` runs `abuild`. That needs `apk add alpine-sdk linux-headers bash coreutils`, a user in the `abuild` group, and a signing key from `abuild-keygen -a -i`. Anywhere else, it runs `abuild` in an `alpine` container with podman (or docker), which signs the packages with a throwaway key. Either way the packages land in `./apkbuild/packages/<repo>/<arch>/`.

| Package | Contents |
| :--- | :--- |
| `bpfc` | bpfc, bpfcd, bpfcctl, the ACL frontend, `/etc/bpfc`, Vim support |
| `bpfc-openrc` | the OpenRC service, `/etc/init.d/bpfcd` and `/etc/conf.d/bpfcd` (installed automatically with OpenRC) |
| `bpfc-doc` | man pages, guides and examples (installed automatically with `docs`) |
| `bpfc-container` | `bpfcd-entrypoint`, to run bpfcd as a container's PID 1 |
| `bpfc-programs` | the included programs, their examples and profiles; depends on bash, gawk and coreutils |
| `bpfc-flowmon` | flow monitoring (architecture-specific), with an OpenRC `bpfc-flows-snapshot` service and the `bpfc-view` group; depends on bash and coreutils |

```bash
apk add --allow-untrusted ./apkbuild/packages/*/x86_64/bpfc-0*.apk \
    ./apkbuild/packages/*/x86_64/bpfc-openrc-*.apk     # --allow-untrusted: the container's key
rc-update add bpfcd && rc-service bpfcd start
rc-service bpfcd reload                                # rescan the files (bpfcctl reload)
ln -s bpfcd /etc/init.d/bpfcd.pod1 && rc-update add bpfcd.pod1   # network namespace pod1
```

The OpenRC service mounts bpffs at `/sys/fs/bpf` if it isn't mounted yet (`bpfcd_mount_bpffs="no"` in `/etc/conf.d/bpfcd` turns that off), and runs bpfcd with `-b`, so it logs to syslog. A namespace instance `bpfcd.<name>` reads `/etc/bpfc/netns/<name>/` and uses `/etc/conf.d/bpfcd.<name>` when that exists. Alpine has no systemd, so the unit files and the sysusers.d file aren't packaged; the `bpfc` group is created when the package is installed.

## Arch Linux packages

```bash
make arch                    # on Arch as a normal user (makepkg), or in an Arch container with podman/docker
make arch ARCH_STATIC=1      # statically linked binaries
make arch MAKEPKG_OPTS=--nocheck
pacman -U archbuild/bpfc-0*.pkg.tar.zst archbuild/bpfc-programs-*.pkg.tar.zst archbuild/bpfc-flowmon-*.pkg.tar.zst
systemctl enable --now bpfcd
```

`make arch` writes `archbuild/PKGBUILD` from `dist/arch/PKGBUILD.in` (version, checksum, and the include files as `backup`) and runs `makepkg`. makepkg refuses to run as root, so as root (or off Arch) `make arch` runs it in an `archlinux:base-devel` container as an unprivileged user. It builds the same four packages as the RPMs: `bpfc`, `bpfc-container`, `bpfc-programs` and `bpfc-flowmon`.

The binaries go in `/usr/bin`, since `/usr/sbin` is a symlink to it on Arch (the units' `/usr/sbin/bpfcd` resolves through it). pacman's systemd hooks create the `bpfc` group from the sysusers.d file. `bpfcd.service` isn't enabled on installation.

## OpenWrt

`dist/openwrt/bpfc` is an OpenWrt package that builds this source tree. Add `dist/openwrt` as a feed to an OpenWrt build tree or SDK:

```bash
echo "src-link bpfc /path/to/bpfc/dist/openwrt" >> feeds.conf     # in the OpenWrt tree or SDK
./scripts/feeds update bpfc && ./scripts/feeds install -a -p bpfc
make menuconfig                                                    # Network -> bpfc, bpfc-programs, bpfc-flowmon, bpfc-vim
make package/bpfc/compile V=s                                      # packages in bin/packages/<arch>/bpfc/
```

`BPFC_SRC=<dir>` builds another checkout. The package copies the tree, cleans out any host build and cross-compiles with the target's toolchain.

| Package | Contents |
| :--- | :--- |
| `bpfc` | bpfc, bpfcd, bpfcctl, the ACL frontend, `/etc/bpfc`, a procd service `/etc/init.d/bpfcd`; depends on `kmod-sched-core` (clsact) and `kmod-sched-bpf` (cls_bpf) |
| `bpfc-programs` | the included programs; depends on bash and gawk, which are large for a small router |
| `bpfc-flowmon` | flow monitoring; `bpfc-flows` depends on bash (`bpfc-flowmon-setup` runs with the router's own shell); no snapshot service or `bpfc-view` group, as root is usually the only user |
| `bpfc-vim` | Vim support for `.bpfc` files (architecture `all`); needs a vim built with `+eval`, such as `vim-fuller` |

There's no `bpfc-container` package for OpenWrt.

**Kernel.** bpfc needs a kernel with the `bpf()` syscall (`CONFIG_BPF_SYSCALL`), and preferably the BPF JIT (`CONFIG_BPF_JIT`) for speed. If `bpfc -T "drop"` fails on the router, enable them with `make kernel_menuconfig` and rebuild the image. TC programs work on OpenWrt 23.05 (kernel 5.15). XDP programs need kernel 5.18 or later, so OpenWrt 24.10 (kernel 6.6) or later.

**Service.**

```bash
/etc/init.d/bpfcd enable && /etc/init.d/bpfcd start
/etc/init.d/bpfcd reload       # rescan the program files; also starts instances for new namespaces
logread -e bpfcd
```

The service mounts bpffs at `/sys/fs/bpf` if needed, runs bpfcd under procd (which restarts it if it exits), and starts an instance for each `/etc/bpfc/netns/<name>/` that has a `bpfc.conf`. `sysupgrade` keeps `/etc/bpfc`.

On OpenWrt:

- **`/var` is in RAM.** Programs written through the REST API (`rest_dir`, `/var/lib/bpfc/interfaces.d` by default) are lost on reboot. Set `rest_dir` under `/etc/bpfc` to keep them, at the cost of flash writes.
- **There's no `bpfc` group.** If you enable the REST API, set `rest_socket_owner = root:root` (or an existing group) in `bpfc.conf`.

## Release packages (GitHub Actions)

`.github/workflows/packages.yml` builds every package type on GitHub's hosted runners when a release is published, and attaches the packages to the release with a `SHA256SUMS` file. GitHub-hosted runners are free for public repositories, including the arm64 ones (`ubuntu-24.04-arm`), so no runners of your own are needed.

| Job | Runs on | Builds |
| :--- | :--- | :--- |
| `source` | ubuntu-24.04 | checks that the tag, `VERSION` and `debian/changelog` agree; the source tarball |
| `rpm` | AlmaLinux 9 and 10 containers, x86_64 and aarch64 | `make check-compile`, `make rpm` (el9 and el10 RPMs, the source RPM) |
| `deb` | Debian 12, 13, Ubuntu 22.04, 24.04 containers, amd64 and arm64 | `make deb` (`+debian12`, `+ubuntu24.04`, ... added to the file names) |
| `apk` | ubuntu-24.04, x86_64 and aarch64 | `make apk` (abuild in an Alpine container) |
| `arch` | ubuntu-24.04 | `make arch` (makepkg in an Arch container); x86_64 only |
| `openwrt` | ubuntu-24.04 | `make openwrt-feed`, then the [OpenWrt SDK action](https://github.com/openwrt/gh-action-sdk) for each package architecture listed in the workflow |
| `release` | ubuntu-24.04 | uploads everything that was built to the release, then fails if any build did |

Architecture-independent packages (`bpfc-programs`, `bpfc-container`, noarch RPMs, the Alpine `-doc` and `-openrc` packages) are taken from the x86_64 builds only.

**To make a release:**

```bash
# 1. Set VERSION (and RELEASE) in the Makefile, and add a matching debian/changelog entry:
dch -v 0.1.2-1 "New upstream release."
git commit -am "Release 0.1.2" && git push
# 2. Tag and publish the release (or use Releases -> Draft a new release on GitHub)
gh release create v0.1.2 --title "bpfc 0.1.2" --generate-notes
```

The workflow starts when the release is published. The tag must be `v<VERSION>` (or `<VERSION>`), or the `source` job stops before anything is built. You can run the whole matrix without a release from the Actions tab (**Packages**, **Run workflow**); the packages are then kept as the run's artifacts. Pull requests that change packaging files (`Makefile`, `debian/`, `dist/`, `programs/`, the workflow) run it too.

**Signing the Alpine packages.** Without a key, `make apk` signs with a throwaway key, and the packages need `apk add --allow-untrusted`. To sign with a key of your own, which users install once in `/etc/apk/keys`:

```bash
mkdir abuild-key
podman run --rm -e PACKAGER="bpfc maintainers <brun064@gmail.com>" -v "$PWD/abuild-key":/out:Z \
    docker.io/library/alpine:3.22 sh -c 'apk add -q abuild && abuild-keygen -n -q && cp /root/.abuild/*.rsa* /out/'
key=$(cd abuild-key && ls *.rsa)                    # <email>-<hex>.rsa, after PACKAGER's address
gh secret set ABUILD_PRIVKEY < "abuild-key/$key"
gh secret set ABUILD_PUBKEY < "abuild-key/$key.pub"
gh variable set ABUILD_KEYNAME --body "$key"
```

Keep `abuild-key/` somewhere safe, outside the repository. The public key is attached to each release (`/etc/apk/keys/<name>.rsa.pub` on the systems that install the packages). Locally, `make apk APK_KEY=path/to/<name>.rsa` signs with the same key.

**OpenWrt release.** The OpenWrt packages are built for `openwrt-24.10`. Set the repository variable `OPENWRT_BRANCH` (`gh variable set OPENWRT_BRANCH --body openwrt-25.12`) to build for another release, and edit the `arch:` list in the workflow for your routers' package architectures (`opkg print-architecture` on the router shows it).

**Self-hosted runners** are only needed for what GitHub's runners can't do: the root test suites on real NICs, say, or builds on hardware you must use. Register one under Settings, Actions, Runners, and change that job's `runs-on` to its labels (`[self-hosted, linux, arm64]`). The package jobs need only a container engine (podman or docker) on the runner.

## Static binaries

`make STATIC=1` (or `make rpm RPMBUILD_OPTS="--with static"`, which needs `glibc-static`, `DEB_BUILD_PROFILES=pkg.bpfc.static make deb`, `make apk APK_STATIC=1` or `make arch ARCH_STATIC=1`) links every binary statically. Against musl (Alpine, or `make CC=musl-gcc STATIC=1` with the kernel headers on musl-gcc's include path) the result is the smallest: about 320 KB for `bpfc`, stripped. The binaries then run in images whose libc doesn't match the build host, or that have none (minimal or distroless containers).

## After installing

```bash
systemctl enable --now bpfcd                    # keep /etc/bpfc/interfaces.d attached
systemctl enable --now bpfcd-netns@<name>       # the same for network namespace <name>
usermod -aG bpfc <user>                         # access to the REST socket, if you enable it
```

See [README.md](README.md#bpfcd-keeping-programs-attached) for how bpfcd works, and `bpfcd(8)`, `bpfcctl(8)` and `bpfc.conf(5)` for the details.

## Containers

The `bpfc-container` package runs bpfcd as a container's main process. [dist/container/README.md](dist/container/README.md) has an example Containerfile, the `podman run` options it needs, and the `BPFCD_*` environment variables that replace `bpfc.conf`.

To test the build, see [TESTING.md](TESTING.md).

## Upgrading

Every package format runs `bpfcctl check --once` after an upgrade:

1. Programs written by an older `bpfc-linkcap-gen` or `bpfc-dataplane-gen` are regenerated with the settings in their header (`--upgrade`).
2. Each bpfcd instance (the default namespace and every `bpfcd-netns@`) compiles every program with the new bpfc, and the result is printed as `bpfcctl reload` prints it: programs that `FAILED` and programs with a `WARNING`.

Nothing stops for a program that no longer compiles: with `on_failure = keep` (the default) its previous version keeps running, marked `failed-kept` in `bpfcctl status`. Fix the file and run `bpfcctl reload`; `bpfcctl show <iface> <dir> <prio>` has bpfc's message. Where the package does not restart bpfcd (Alpine, Arch, OpenWrt without procd restarting it), the check says that bpfcd still runs the old version: restart it to compile with the new one.

To see what an upgrade would do before installing it, compile your files with the new `bpfc -T -f <file>` (add `-i <iface> -d <dir>` as bpfcd would).
