#!/usr/bin/env bash
set -euo pipefail

cd /builder
if [ ! -f rules.mk ]; then
	bash setup.sh
fi

if [ "$BUILD_MODE" = gluon ]; then
	# Gluon pins its feeds independently of the SDK release.
	# shellcheck source=/dev/null
	. /gluon/modules
	{
		sed -n \
			-e 's,^src-git-full ,src-git ,' \
			-e 's,https://git.openwrt.org/openwrt/,https://github.com/openwrt/,' \
			-e '/^src-[a-z-]* \(--[^ ]* \)*base /p' feeds.conf.default
		echo "src-link gluon_base /gluon/package"
		for feed in $GLUON_FEEDS; do
			case "$feed" in
				gluon) echo "src-git gluon $PACKAGES_GLUON_REPO^$PACKAGES_GLUON_COMMIT" ;;
				packages) echo "src-git packages $PACKAGES_PACKAGES_REPO^$PACKAGES_PACKAGES_COMMIT" ;;
				routing) echo "src-git routing $PACKAGES_ROUTING_REPO^$PACKAGES_ROUTING_COMMIT" ;;
				*) echo "Unknown Gluon feed: $feed" >&2; exit 1 ;;
			esac
		done
	} > feeds.conf
	package=ffmuc-ebpf-clat
else
	cp feeds.conf.default feeds.conf
	package=ebpf-clat
fi
echo "src-link ci /feed" >> feeds.conf

./scripts/feeds update -a
./scripts/feeds install -p ci "$package"
{
	echo '# CONFIG_ALL is not set'
	echo '# CONFIG_ALL_KMODS is not set'
	echo '# CONFIG_ALL_NONSHARED is not set'
	echo "CONFIG_PACKAGE_${package}=m"
	if [ "$BUILD_MODE" = gluon ]; then
		echo 'CONFIG_GLUON_SITEDIR="/gluon/contrib/ci/minimal-site"'
	fi
} >> .config
make defconfig
grep -q "^CONFIG_PACKAGE_${package}=[ym]$" .config
make -j"$(nproc)" "package/${package}/compile" V=s

find bin/packages -type f \( -name "${package}_*.ipk" -o -name "${package}-[0-9]*.apk" \) \
	-exec cp {} /artifacts/ \;
test -n "$(ls -A /artifacts)"
