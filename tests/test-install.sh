#!/bin/bash
#
# test-install.sh - what `make install` and the RPM put where.
#
# Installs into a scratch DESTDIR and checks the binaries, the docs and
# everything under programs/ (each program's executables, profiles, design
# notes and examples, found the same way the Makefile finds them). As root,
# the installed generator is run with a mount namespace that puts the
# scratch /usr/share in place, so its default profile path is what gets
# tested. When rpmbuild is installed, `make rpm` is built and the file lists
# of bpfc and bpfc-programs checked too (on a system whose rpm database doesn't list the build
# dependencies, such as Debian or Ubuntu, with --nodeps). When
# dpkg-buildpackage and the Debian build dependencies are installed, `make
# deb` is built and the three .debs checked the same way.
#
#   INSTALL_RPM=0   skip the RPM build
#   INSTALL_DEB=0   skip the .deb build

cd "$(dirname "$0")/.." || exit 1
source tests/lib.sh

T=$(mktemp -d)
cleanup() { rm -rf "$T"; rm -f "$TESTS_FAILED_FILE"; }
trap cleanup EXIT
R=$T/root

make -s all >/dev/null 2>&1 || { test_fail "build"; tests_exit; }
if ! make -s install DESTDIR="$R" > "$T/install.log" 2>&1; then
	test_fail "make install"; sed 's/^/    /' "$T/install.log"; tests_exit
fi

for f in bpfc bpfcd bpfcctl bpfcd-entrypoint; do
	check "installed /usr/sbin/$f, executable" test -x "$R/usr/sbin/$f"
done

# What programs/ holds, by the Makefile's rules: executables, profiles,
# *.md and examples/ of each programs/<name>/. The Makefile's
# SEPARATE_PROGRAMS (flowmon) have packages of their own (bpfc-<name>) and
# are checked apart.
SEPARATE=$(sed -n 's/^SEPARATE_PROGRAMS *= *//p' Makefile)
PROGRAMS=; PROG_TOOLS=; PROG_PROFILES=; PROG_DOCS=; SEP_TOOLS=
for d in programs/*/; do
	d=${d%/}; n=${d#programs/}
	case " $SEPARATE " in *" $n "*)
		for f in "$d"/*; do [ -f "$f" ] && [ -x "$f" ] && SEP_TOOLS="$SEP_TOOLS ${f##*/}"; done
		continue ;;
	esac
	PROGRAMS="$PROGRAMS $n"
	for f in "$d"/*; do
		[ -f "$f" ] || continue
		case $f in *.md) PROG_DOCS="$PROG_DOCS $n/${f##*/}"; continue ;; esac
		[ -x "$f" ] && PROG_TOOLS="$PROG_TOOLS ${f##*/}"
	done
	for f in "$d"/profiles/*.profile; do
		[ -f "$f" ] && PROG_PROFILES="$PROG_PROFILES $n/profiles/${f##*/}"
	done
done
for n in dataplane ecmp flowmon linkcap; do
	check "programs/$n is there" test -d "programs/$n"
done
check "flowmon is a separate program" eval 'case " $SEPARATE " in *" flowmon "*) true ;; *) false ;; esac'
for f in bpfc-dataplane-gen bpfc-dataplane-status bpfc-ecmp-gen bpfc-ecmp-status bpfc-linkcap-gen bpfc-linkcap-status; do
	check "programs/ has the tool $f" eval 'case " $PROG_TOOLS " in *" $f "*) true ;; *) false ;; esac'
done
for f in bpfc-flows bpfc-flowmon-setup; do
	check "programs/flowmon has the tool $f" eval 'case " $SEP_TOOLS " in *" $f "*) true ;; *) false ;; esac'
done
for f in $PROG_TOOLS $SEP_TOOLS; do
	check "installed /usr/sbin/$f, executable" test -x "$R/usr/sbin/$f"
done
for n in $PROGRAMS; do
	ls "programs/$n"/profiles/*.profile >/dev/null 2>&1 || continue
	missing=
	for p in "programs/$n"/profiles/*.profile; do
		[ -f "$R/usr/share/bpfc/$n/profiles/$(basename "$p")" ] || missing="$missing $(basename "$p")"
	done
	check "every built-in profile installed in /usr/share/bpfc/$n/profiles${missing:+ (missing:$missing)}" [ -z "$missing" ]
	check "local profile directory /etc/bpfc/$n/profiles.d" test -d "$R/etc/bpfc/$n/profiles.d"
done
for f in $PROG_DOCS; do
	check "$f in the bpfc-programs docs" test -f "$R/usr/share/doc/bpfc-programs/$f"
done
for n in $PROGRAMS; do
	[ -d "programs/$n/examples" ] || continue
	check "programs/$n/examples in the bpfc-programs docs, complete" eval \
		'[ "$(cd "programs/$n" && find examples -type f | sort)" = "$(cd "$R/usr/share/doc/bpfc-programs/$n" && find examples -type f | sort)" ]'
done
# bpfc-flowmon: its programs in /usr/share/bpfc/flowmon, its examples straight
# in its own docs, its include file, nothing of it in bpfc-programs.
check "flowmon's programs in /usr/share/bpfc/flowmon" eval \
	'[ "$(cd programs/flowmon/share && ls)" = "$(cd "$R/usr/share/bpfc/flowmon" && ls)" ]'
check "flowmon's examples in the bpfc-flowmon docs, complete" eval \
	'[ "$(cd programs/flowmon && find examples -type f | sort)" = "$(cd "$R/usr/share/doc/bpfc-flowmon" && find examples -type f | sort)" ]'
check "flowmon's include file in /etc/bpfc/include" test -f "$R/etc/bpfc/include/encap.bpfc"
check "nothing of flowmon in the bpfc-programs docs" eval '! test -e "$R/usr/share/doc/bpfc-programs/flowmon"'
check "installed bpfc-flowmon-setup uses the installed programs" grep -q '^DATA=/usr/share/bpfc/flowmon/$' "$R/usr/sbin/bpfc-flowmon-setup"
make -s install-flowmon DESTDIR="$T/fm" FLOWMON_FILELIST="$T/fm.files" PROGRAMS_FILELIST="$T/fm-other.files" >/dev/null 2>&1
check "install-flowmon: flowmon only, and its file list" eval \
	'test -x "$T/fm/usr/sbin/bpfc-flows" && ! test -e "$T/fm/usr/sbin/bpfc-dedup" &&
	 [ "$(sort "$T/fm.files" | tr "\n" " ")" = "%config(noreplace) /etc/bpfc/include/encap.bpfc /usr/lib/systemd/system/bpfc-flows-snapshot.service /usr/lib/systemd/system/bpfc-flows-snapshot@.service /usr/lib/sysusers.d/bpfc-flowmon.conf /usr/sbin/bpfc-flowmon-setup /usr/sbin/bpfc-flows /usr/share/bpfc/flowmon/ " ] &&
	 ! test -s "$T/fm-other.files"'
check "bpfc-flowmon: snapshot units and the bpfc-view group" eval \
	'test -f "$T/fm/usr/lib/systemd/system/bpfc-flows-snapshot.service" && test -f "$T/fm/usr/lib/systemd/system/bpfc-flows-snapshot@.service" &&
	 grep -q "^ExecStart=/usr/sbin/bpfc-flows --snapshot /run/bpfc-flows --every 5$" "$T/fm/usr/lib/systemd/system/bpfc-flows-snapshot.service" &&
	 grep -q "^ExecStart=/usr/sbin/bpfc-flows -n %i --snapshot /run/bpfc-flows/netns/%i --every 5$" "$T/fm/usr/lib/systemd/system/bpfc-flows-snapshot@.service" &&
	 grep -q "^g bpfc-view " "$T/fm/usr/lib/sysusers.d/bpfc-flowmon.conf"'
if command -v systemd-analyze >/dev/null 2>&1; then
	check "snapshot units pass systemd-analyze verify" eval '[ -z "$(cd "$T/fm/usr/lib/systemd/system" && systemd-analyze verify ./bpfc-flows-snapshot.service ./bpfc-flows-snapshot@.service 2>&1 | grep -v "/usr/sbin/bpfc-flows is not executable")" ]'
fi
check "the bpfc-view group is made in every format" eval \
	'sed -n "/^%pre flowmon/,/^%post flowmon/p" dist/bpfc.spec.in | grep -q "groupadd -r bpfc-view" &&
	 grep -q "groupadd --system bpfc-view" debian/bpfc-flowmon.postinst && grep -q "addgroup -S bpfc-view" dist/alpine/bpfc-flowmon.pre-install &&
	 grep -q "\$pkgname-flowmon.pre-install" dist/alpine/APKBUILD.in && grep -q "dist/alpine/bpfc-flowmon.pre-install" Makefile'
check "the snapshot service in every format with a service manager" eval \
	'grep -q "systemd_post bpfc-flows-snapshot.service" dist/bpfc.spec.in && grep -q "dh_installsystemd -pbpfc-flowmon --no-enable bpfc-flows-snapshot.service" debian/rules &&
	 grep -q "bpfc-flows-snapshot.initd" dist/alpine/APKBUILD.in && grep -q "sha512sum.*bpfc-flows-snapshot.initd" Makefile &&
	 sed -n "/^define Package\/bpfc-flowmon\/install/,/^endef/p" dist/openwrt/bpfc/Makefile | grep -q "rm -rf .*usr/lib/systemd"'
make -s install-flowmon DESTDIR="$T/fm-alt" DATADIR=/opt/bpfc/share >/dev/null 2>&1
check "install-flowmon: setup told where DATADIR put the programs" eval \
	'grep -q "^DATA=/opt/bpfc/share/bpfc/flowmon/$" "$T/fm-alt/usr/sbin/bpfc-flowmon-setup" && test -f "$T/fm-alt/opt/bpfc/share/bpfc/flowmon/flowmon.bpfc"'

# A program added to programs/ is installed without touching the Makefile.
mkdir -p "$T/src" && tar -cf - --exclude=rpmbuild --exclude='bpfc-*.tar.gz' . | tar -xf - -C "$T/src"
mkdir -p "$T/src/programs/zz-new/profiles" "$T/src/programs/zz-new/examples/interfaces.d/eth0/ingress"
printf '#!/bin/bash\nPROFILES=/usr/share/bpfc/zz-new/profiles\n' > "$T/src/programs/zz-new/bpfc-zz-new"
chmod 0755 "$T/src/programs/zz-new/bpfc-zz-new"
echo "not a tool" > "$T/src/programs/zz-new/notes.txt"
echo "# zz-new" > "$T/src/programs/zz-new/DESIGN.md"
echo "x" > "$T/src/programs/zz-new/profiles/one.profile"
echo "pass" > "$T/src/programs/zz-new/examples/interfaces.d/eth0/ingress/10.bpfc"
make -s -C "$T/src" install-programs DESTDIR="$T/new" PROGRAMS_FILELIST="$T/new.files" > "$T/new.log" 2>&1
N=$T/new
check "new program: its tool is installed, other files are not" eval \
	'test -x "$N/usr/sbin/bpfc-zz-new" && cmp -s "$T/src/programs/zz-new/bpfc-zz-new" "$N/usr/sbin/bpfc-zz-new" && ! test -e "$N/usr/sbin/notes.txt"'
check "new program: profile, profiles.d, DESIGN.md and example installed" eval \
	'test -f "$N/usr/share/bpfc/zz-new/profiles/one.profile" && test -d "$N/etc/bpfc/zz-new/profiles.d" &&
	 test -f "$N/usr/share/doc/bpfc-programs/zz-new/DESIGN.md" &&
	 test -f "$N/usr/share/doc/bpfc-programs/zz-new/examples/interfaces.d/eth0/ingress/10.bpfc"'
check "new program: in the RPM file list" eval \
	'grep -qx /usr/sbin/bpfc-zz-new "$T/new.files" && grep -qx "%dir /etc/bpfc/zz-new/profiles.d" "$T/new.files"'
check "RPM file list: every tool, and no profiles.d for a program without profiles" eval \
	'for f in $PROG_TOOLS; do grep -qx "/usr/sbin/$f" "$T/new.files" || exit 1; done; ! grep -q flowmon "$T/new.files"'
make -s -C "$T/src" install-programs DESTDIR="$T/new-alt" PREFIX=/opt/bpfc >/dev/null 2>&1
check "new program: told where DATADIR put its files" \
	grep -qx 'PROFILES=/opt/bpfc/share/bpfc/zz-new/profiles' "$T/new-alt/opt/bpfc/sbin/bpfc-zz-new"

# Upgrading bpfc or bpfc-programs runs bpfcctl check --once (generated
# programs regenerated, every program recompiled, failures listed), in every
# package format.
for f in dist/bpfc.spec.in debian/bpfc.postinst debian/bpfc-programs.postinst debian/bpfc-flowmon.postinst \
         dist/alpine/bpfc.post-upgrade dist/alpine/bpfc-programs.post-upgrade dist/alpine/bpfc-flowmon.post-upgrade \
         dist/arch/bpfc.install dist/arch/bpfc-programs.install dist/arch/bpfc-flowmon.install \
         dist/openwrt/bpfc/Makefile; do
	check "upgrade hook runs bpfcctl check --once: $f" grep -q 'bpfcctl check --once' "$f"
done
check "RPM: check in %posttrans of bpfc, bpfc-programs and bpfc-flowmon" eval \
	'[ "$(grep -c "^%posttrans" dist/bpfc.spec.in)" = 3 ]'
check "OpenWrt: the three packages have the hook" eval \
	'[ "$(grep -c "bpfcctl check --once" dist/openwrt/bpfc/Makefile)" = 3 ]'
check "the bpfc-flowmon hooks are wired in" eval \
	'grep -q "\$pkgname-flowmon.post-upgrade" dist/alpine/APKBUILD.in && grep -q "install=bpfc-flowmon.install" dist/arch/PKGBUILD.in &&
	 grep -q "dist/arch/bpfc-flowmon.install" Makefile && grep -q "dist/alpine/bpfc-flowmon.post-upgrade" Makefile'
check "bpfc-flowmon is architecture-specific everywhere" eval \
	'grep -q "^	\$pkgname-flowmon:flowmon\$" dist/alpine/APKBUILD.in &&
	 sed -n "/^package_bpfc-flowmon/,/^}/p" dist/arch/PKGBUILD.in | grep -vq "arch=(any)" &&
	 ! sed -n "/^%package flowmon/,/^%description/p" dist/bpfc.spec.in | grep -q BuildArch &&
	 sed -n "/^Package: bpfc-flowmon/,/^Description/p" debian/control | grep -qx "Architecture: linux-any" &&
	 ! sed -n "/^define Package\/bpfc-flowmon\$/,/^endef/p" dist/openwrt/bpfc/Makefile | grep -q PKGARCH'
check "the Alpine and Arch hooks are wired in" eval \
	'grep -q "bpfc.post-upgrade bpfc-programs.post-upgrade\|\$pkgname.post-upgrade \$pkgname-programs.post-upgrade" dist/alpine/APKBUILD.in && grep -q "install=bpfc-programs.install" dist/arch/PKGBUILD.in && grep -q "install=bpfc.install" dist/arch/PKGBUILD.in && grep -q "dist/arch/bpfc.install dist/arch/bpfc-programs.install" Makefile && grep -q "dist/alpine/bpfc.post-upgrade" Makefile && grep -q "dist/alpine/bpfc-programs.post-upgrade" Makefile'
check "REST program directories /var/lib/bpfc/interfaces.d and netns" eval \
	'test -d "$R/var/lib/bpfc/interfaces.d" && test -d "$R/var/lib/bpfc/netns"'
check "sysusers.d declares the bpfc group" grep -q '^g bpfc' "$R/usr/lib/sysusers.d/bpfc.conf"
V=usr/share/vim/vimfiles/plugin/bpfc.vim
check "Vim support installed; Neovim's is a relative link to it" eval \
	'cmp -s dist/vim/bpfc.vim "$R/$V" && [ "$(readlink "$R/usr/share/nvim/site/plugin/bpfc.vim")" = ../../../vim/vimfiles/plugin/bpfc.vim ] && cmp -s "$R/$V" "$R/usr/share/nvim/site/plugin/bpfc.vim"'
check "Vim support in every package format (OpenWrt: bpfc-vim)" eval \
	'grep -q "^install-core:.* install-vim" Makefile && grep -q "vimfiles/plugin/bpfc.vim" dist/bpfc.spec.in &&
	 grep -q "install-core" debian/rules && grep -q "install-core" dist/alpine/APKBUILD.in && grep -q "install-core" dist/arch/PKGBUILD.in &&
	 sed -n "/^define Package\/bpfc-vim\/install/,/^endef/p" dist/openwrt/bpfc/Makefile | grep -q install-vim && grep -q "BuildPackage,bpfc-vim" dist/openwrt/bpfc/Makefile'
# Every included .bpfc file must come up without errors or unknown fields: a
# new command or field needs an entry in the tables at the top of bpfc.vim.
if command -v vim >/dev/null && vim --version | grep -q '+eval' && [ "$(vim -es -u NONE -c 'verbose echo v:version' -c 'qa!' 2>&1 </dev/null | tr -dc 0-9)" -ge 802 ]; then
	cat > "$T/check.vim" <<-'EOF'
		set nomore
		filetype plugin indent on
		syntax on
		let out = []
		for f in readfile($BPFC_VIM_LIST)
		  execute 'edit' fnameescape(f)
		  if &filetype !=# 'bpfc' || !exists('b:current_syntax') | call add(out, f . ': not set up') | endif
		  for i in getloclist(0)
		    if i.type ==# 'E' | call add(out, f . ':' . i.lnum . ': ' . i.text) | endif
		  endfor
		endfor
		call writefile(out + ['done'], $BPFC_VIM_OUT)
		qa!
	EOF
	find "$PWD/dist/examples" "$PWD/programs" -name '*.bpfc' > "$T/vim.list"
	BPFC_VIM_LIST=$T/vim.list BPFC_VIM_OUT=$T/vim.out timeout 120 vim -es -N -i NONE -n -u NONE \
		--cmd "source $R/$V" -S "$T/check.vim" </dev/null >/dev/null 2>&1
	check "Vim: no errors shown in any example or program" eval '[ "$(cat "$T/vim.out" 2>/dev/null)" = done ]'
	[ "$(cat "$T/vim.out" 2>/dev/null)" = done ] || sed 's/^/    /' "$T/vim.out" 2>/dev/null
else
	test_skip "Vim: the examples in the editor (no vim 8.2+ with +eval)"
fi
check "XDP and TC examples in the bpfc docs" eval \
	'test -f "$R/usr/share/doc/bpfc/examples/xdp/router.bpfc" && test -f "$R/usr/share/doc/bpfc/examples/xdp/ip-lib.bpfc" && test -f "$R/usr/share/doc/bpfc/examples/tc/policer.bpfc"'
check "installed generator is the source one (default DATADIR)" cmp -s programs/dataplane/bpfc-dataplane-gen "$R/usr/sbin/bpfc-dataplane-gen"
check "installed generator lists the profiles from the installed directory" eval \
	'"$R/usr/sbin/bpfc-dataplane-gen" --profile-dir "$R/usr/share/bpfc/dataplane/profiles" --list-profiles | grep -q "^leo "'

# Another DATADIR: the generator is told where its profiles went.
make -s install DESTDIR="$T/alt" PREFIX=/opt/bpfc >/dev/null 2>&1
check "DATADIR=/opt/bpfc/share: generator looks there" \
	grep -q '^PROFILE_DIRS=(.* /opt/bpfc/share/bpfc/dataplane/profiles ' "$T/alt/opt/bpfc/sbin/bpfc-dataplane-gen"

# The default path, for real: the scratch /usr/share mounted over the host's.
if [ "$(id -u)" -eq 0 ] && command -v unshare >/dev/null; then
	mkdir -p "$T/out"
	if unshare -m sh -c "mount --bind '$R/usr/share' /usr/share && \
	    '$R/usr/sbin/bpfc-dataplane-gen' --list-profiles > '$T/list' && \
	    '$R/usr/sbin/bpfc-dataplane-gen' -i lo -o '$T/out' --profile leo > /dev/null" 2> "$T/ns.err"; then
		check "installed generator finds the built-in profiles by default" eval \
			'[ "$(grep -c /usr/share/bpfc/dataplane/profiles/ "$T/list")" -eq "$(ls programs/dataplane/profiles/*.profile | wc -l)" ]'
		check "installed generator writes a leo dataplane" eval \
			'grep -q "profile=leo" "$T/out/lo/egress/100.bpfc" && ls "$T"/out/lo/ingress/*.bpfc | wc -l | grep -qx 4'
	else
		test_fail "installed generator in a mount namespace"; sed 's/^/    /' "$T/ns.err"
	fi
else
	test_skip "installed generator with its default profile path (needs root and unshare)"
fi

# The RPM.
if [ "${INSTALL_RPM:-1}" = 0 ]; then
	test_skip "RPM contents (INSTALL_RPM=0)"
elif ! command -v rpmbuild >/dev/null; then
	test_skip "RPM contents (no rpmbuild: dnf install rpm-build)"
else
	opts=
	rpm -q rpm >/dev/null 2>&1 || opts=--nodeps   # rpm db doesn't know the host's packages
	had_tarball=; ls bpfc-*.tar.gz >/dev/null 2>&1 && had_tarball=1
	if make -s rpm RPMTOP="$T/rpmbuild" RPMBUILD_OPTS="$opts --quiet" > "$T/rpm.log" 2>&1; then
		rpmf=$(find "$T/rpmbuild/RPMS" -name 'bpfc-[0-9]*.rpm' | head -1)
		srpmf=$(find "$T/rpmbuild/RPMS" -name 'bpfc-programs-[0-9]*.noarch.rpm' | head -1)
		rpm -qlp "$rpmf" > "$T/core" 2>/dev/null
		rpm -qlp "$srpmf" > "$T/files" 2>/dev/null
		rpm -qRp "$srpmf" > "$T/requires" 2>/dev/null
		check "bpfc-programs is a noarch package" test -n "$srpmf"
		check "no bpfc-scripts package is built" eval '[ -z "$(find "$T/rpmbuild/RPMS" -name "bpfc-scripts-*")" ]'
		for f in $PROG_TOOLS; do
			check "bpfc-programs has /usr/sbin/$f" grep -qx "/usr/sbin/$f" "$T/files"
			check "bpfc itself does not have $f" eval '! grep -qx "/usr/sbin/$f" "$T/core"'
		done
		for f in $PROG_DOCS; do
			check "bpfc-programs has /usr/share/doc/bpfc-programs/$f" grep -qx "/usr/share/doc/bpfc-programs/$f" "$T/files"
		done
		for n in $PROGRAMS; do
			[ -d "programs/$n/examples" ] || continue
			missing=
			while IFS= read -r f; do
				grep -qxF "/usr/share/doc/bpfc-programs/$n/$f" "$T/files" || missing="$missing $f"
			done < <(cd "programs/$n" && find examples -type f)
			check "bpfc-programs has every example of $n${missing:+ (missing:$missing)}" [ -z "$missing" ]
		done
		check "bpfc itself has no files of a program" eval '! grep -qE "dataplane|ecmp|flowmon|linkcap|bpfc-programs" "$T/core"'
		check "bpfc itself has the binaries" eval 'grep -qx /usr/sbin/bpfc "$T/core" && grep -qx /usr/sbin/bpfcd "$T/core"'
		check "bpfc has the Vim support" eval 'grep -qx "/$V" "$T/core" && grep -qx /usr/share/nvim/site/plugin/bpfc.vim "$T/core"'
		check "bpfc owns /var/lib/bpfc/interfaces.d and the sysusers file" eval \
			'grep -qx /var/lib/bpfc/interfaces.d "$T/core" && grep -qx /usr/lib/sysusers.d/bpfc.conf "$T/core"'
		rpm -qp --scripts "$rpmf" > "$T/scripts" 2>/dev/null
		check "bpfc creates the bpfc group before installing" grep -q 'groupadd -r bpfc' "$T/scripts"
		missing=
		for p in $PROG_PROFILES; do
			grep -qx "/usr/share/bpfc/$p" "$T/files" || missing="$missing $p"
		done
		check "bpfc-programs has every built-in profile${missing:+ (missing:$missing)}" [ -z "$missing" ]
		for n in $PROGRAMS; do
			ls "programs/$n"/profiles/*.profile >/dev/null 2>&1 || continue
			check "bpfc-programs has /etc/bpfc/$n/profiles.d" grep -qx "/etc/bpfc/$n/profiles.d" "$T/files"
		done
		rpm -qp --obsoletes "$srpmf" > "$T/obsoletes" 2>/dev/null; rpm -qp --provides "$srpmf" > "$T/provides" 2>/dev/null
		check "bpfc-programs obsoletes and provides bpfc-scripts" eval \
			'grep -q "^bpfc-scripts < " "$T/obsoletes" && grep -q "^bpfc-scripts = " "$T/provides"'
		check "bpfc-programs requires bpfc of the same build, bash and gawk" eval \
			'grep -qx "bpfc = $(rpm -qp --qf "%{VERSION}-%{RELEASE}" "$rpmf")" "$T/requires" && grep -qx bash "$T/requires" && grep -qx gawk "$T/requires"'
		fmf=$(find "$T/rpmbuild/RPMS" -name 'bpfc-flowmon-[0-9]*.rpm' ! -name '*.noarch.rpm' | head -1)
		check "bpfc-flowmon is an architecture-specific package" test -n "$fmf"
		rpm -qlp "$fmf" > "$T/fm-rpm" 2>/dev/null
		for f in $SEP_TOOLS; do
			check "bpfc-flowmon has /usr/sbin/$f, bpfc-programs not" eval 'grep -qx "/usr/sbin/$f" "$T/fm-rpm" && ! grep -qx "/usr/sbin/$f" "$T/files"'
		done
		check "bpfc-flowmon has its programs, docs and include file" eval \
			'grep -qx /usr/share/bpfc/flowmon/flowmon.bpfc "$T/fm-rpm" && grep -qx /usr/share/bpfc/flowmon/flowmon-dns.bpfc "$T/fm-rpm" &&
			 grep -qx "/usr/share/doc/bpfc-flowmon/examples/interfaces.d/%all%/ingress/10.bpfc" "$T/fm-rpm" && grep -qx /etc/bpfc/include/encap.bpfc "$T/fm-rpm"'
		check "bpfc-programs has nothing of flowmon" eval '! grep -q flowmon "$T/files" && ! grep -qx /etc/bpfc/include/encap.bpfc "$T/files"'
		check "bpfc-flowmon requires bpfc of the same build, conflicts with an older bpfc-programs" eval \
			'rpm -qRp "$fmf" 2>/dev/null | grep -qx "bpfc = $(rpm -qp --qf "%{VERSION}-%{RELEASE}" "$rpmf")" && rpm -qp --conflicts "$fmf" 2>/dev/null | grep -q "^bpfc-programs < "'
		check "bpfc-flowmon has the snapshot units and group" eval 'grep -qx /usr/lib/systemd/system/bpfc-flows-snapshot.service "$T/fm-rpm" && grep -qx /usr/lib/sysusers.d/bpfc-flowmon.conf "$T/fm-rpm"'
		check "bpfc-programs recommends bpfc-flowmon" eval 'rpm -qp --recommends "$srpmf" 2>/dev/null | grep -q "^bpfc-flowmon = "'
	else
		test_fail "make rpm"; tail -20 "$T/rpm.log" | sed 's/^/    /'
	fi
	[ -n "$had_tarball" ] || rm -f bpfc-*.tar.gz
fi

# The .debs.
if [ "${INSTALL_DEB:-1}" = 0 ]; then
	test_skip "Debian packages (INSTALL_DEB=0)"
elif ! command -v dpkg-buildpackage >/dev/null; then
	test_skip "Debian packages (no dpkg-buildpackage: apt install dpkg-dev debhelper)"
elif ! dpkg-checkbuilddeps debian/control >/dev/null 2>&1; then
	test_skip "Debian packages (build dependencies missing: $(dpkg-checkbuilddeps debian/control 2>&1 | sed 's/.*Unmet build dependencies: //'))"
else
	had_tarball=; ls bpfc-*.tar.gz >/dev/null 2>&1 && had_tarball=1
	if DEB_BUILD_OPTIONS=nocheck make -s deb DEBTOP="$T/debbuild" DEBBUILD_OPTS="-b" > "$T/deb.log" 2>&1; then
		core=$(find "$T/debbuild" -maxdepth 1 -name 'bpfc_*.deb' | head -1)
		progs=$(find "$T/debbuild" -maxdepth 1 -name 'bpfc-programs_*_all.deb' | head -1)
		cont=$(find "$T/debbuild" -maxdepth 1 -name 'bpfc-container_*_all.deb' | head -1)
		check "deb: bpfc, bpfc-programs (all) and bpfc-container (all) built" eval '[ -n "$core" ] && [ -n "$progs" ] && [ -n "$cont" ]'
		dpkg-deb -c "$core" | awk '{print substr($6, 2)}' > "$T/deb-core"
		dpkg-deb -c "$progs" | awk '{print substr($6, 2)}' > "$T/deb-files"
		dpkg-deb -c "$cont" | awk '{print substr($6, 2)}' > "$T/deb-cont"
		for f in $PROG_TOOLS; do
			check "deb: bpfc-programs has /usr/sbin/$f" grep -qx "/usr/sbin/$f" "$T/deb-files"
			check "deb: bpfc itself does not have $f" eval '! grep -qx "/usr/sbin/$f" "$T/deb-core"'
		done
		for n in $PROGRAMS; do
			[ -d "programs/$n/examples" ] || continue
			missing=
			while IFS= read -r f; do
				grep -qxF "/usr/share/doc/bpfc-programs/$n/$f" "$T/deb-files" || missing="$missing $f"
			done < <(cd "programs/$n" && find examples -type f)
			check "deb: bpfc-programs has every example of $n, uncompressed${missing:+ (missing:$missing)}" [ -z "$missing" ]
		done
		missing=
		for p in $PROG_PROFILES; do
			grep -qx "/usr/share/bpfc/$p" "$T/deb-files" || missing="$missing $p"
		done
		check "deb: bpfc-programs has every built-in profile${missing:+ (missing:$missing)}" [ -z "$missing" ]
		for n in $PROGRAMS; do
			ls "programs/$n"/profiles/*.profile >/dev/null 2>&1 || continue
			check "deb: bpfc-programs has /etc/bpfc/$n/profiles.d" grep -qx "/etc/bpfc/$n/profiles.d/" "$T/deb-files"
		done
		check "deb: bpfc itself has no files of a program" eval '! grep -qE "dataplane|ecmp|flowmon|linkcap|bpfc-programs" "$T/deb-core"'
		check "deb: bpfc has the binaries, the ACL frontend and the units" eval \
			'grep -qx /usr/sbin/bpfc "$T/deb-core" && grep -qx /usr/sbin/bpfcd "$T/deb-core" &&
			 grep -qx /usr/libexec/bpfc/frontends/acl "$T/deb-core" && grep -q "/systemd/system/bpfcd.service$" "$T/deb-core" &&
			 grep -q "/systemd/system/bpfcd-netns@.service$" "$T/deb-core"'
		check "deb: bpfc has the Vim support" eval 'grep -qx "/$V" "$T/deb-core" && grep -qx /usr/share/nvim/site/plugin/bpfc.vim "$T/deb-core"'
		check "deb: bpfc owns /var/lib/bpfc/interfaces.d and the sysusers file" eval \
			'grep -qx /var/lib/bpfc/interfaces.d/ "$T/deb-core" && grep -qx /usr/lib/sysusers.d/bpfc.conf "$T/deb-core"'
		check "deb: the container entrypoint is only in bpfc-container" eval \
			'grep -qx /usr/sbin/bpfcd-entrypoint "$T/deb-cont" && ! grep -qx /usr/sbin/bpfcd-entrypoint "$T/deb-core"'
		dpkg-deb --ctrl-tarfile "$core" | tar -xO ./conffiles > "$T/deb-conf" 2>/dev/null
		dpkg-deb --ctrl-tarfile "$progs" | tar -xO ./conffiles > "$T/deb-pconf" 2>/dev/null
		check "deb: bpfc.conf and the include files are conffiles" eval \
			'grep -qx /etc/bpfc/bpfc.conf "$T/deb-conf" && grep -q "^/etc/bpfc/include/" "$T/deb-pconf"'
		dpkg-deb --ctrl-tarfile "$core" | tar -xO ./postinst > "$T/deb-postinst" 2>/dev/null
		check "deb: bpfc creates the bpfc group" grep -q 'groupadd --system bpfc' "$T/deb-postinst"
		check "deb: bpfcd.service is not enabled on installation" eval '! grep -q "deb-systemd-helper enable .bpfcd.service" "$T/deb-postinst" || grep -q "was-enabled .bpfcd.service" "$T/deb-postinst"'
		ver=$(dpkg-deb -f "$core" Version)
		check "deb: bpfc-programs requires bpfc of the same build and gawk" eval \
			'dpkg-deb -f "$progs" Depends | grep -q "bpfc (>= $ver), bpfc (<< $ver.1~)" && dpkg-deb -f "$progs" Depends | grep -qw gawk'
		fm=$(find "$T/debbuild" -maxdepth 1 -name 'bpfc-flowmon_*.deb' ! -name '*_all.deb' | head -1)
		check "deb: bpfc-flowmon is architecture-specific" test -n "$fm"
		dpkg-deb -c "$fm" | awk '{print substr($6, 2)}' > "$T/deb-fm"
		for f in $SEP_TOOLS; do
			check "deb: bpfc-flowmon has /usr/sbin/$f, bpfc-programs not" eval 'grep -qx "/usr/sbin/$f" "$T/deb-fm" && ! grep -qx "/usr/sbin/$f" "$T/deb-files"'
		done
		check "deb: bpfc-flowmon has its programs, uncompressed examples and include file" eval \
			'grep -qx /usr/share/bpfc/flowmon/flowmon.bpfc "$T/deb-fm" && grep -qx "/usr/share/doc/bpfc-flowmon/examples/interfaces.d/%all%/egress/20.bpfc" "$T/deb-fm" &&
			 grep -qx /etc/bpfc/include/encap.bpfc "$T/deb-fm" && ! grep -q flowmon "$T/deb-files"'
		check "deb: bpfc-flowmon breaks and replaces an older bpfc-programs" eval \
			'dpkg-deb -f "$fm" Breaks | grep -q "bpfc-programs (<< " && dpkg-deb -f "$fm" Replaces | grep -q "bpfc-programs (<< "'
		dpkg-deb --ctrl-tarfile "$fm" | tar -xO ./conffiles > "$T/deb-fmconf" 2>/dev/null
		check "deb: encap.bpfc is a conffile of bpfc-flowmon" grep -qx /etc/bpfc/include/encap.bpfc "$T/deb-fmconf"
		check "deb: debian/changelog is at the Makefile's version" eval \
			'[ "${ver%-*}" = "$(sed -n "s/^VERSION *?= *//p" Makefile)" ]'
	else
		test_fail "make deb"; tail -20 "$T/deb.log" | sed 's/^/    /'
	fi
	[ -n "$had_tarball" ] || rm -f bpfc-*.tar.gz
fi

tests_exit
