#!/bin/sh
set -e

# Save local edits before opkg/apk replaces the installed resources.
# Embed the inventory in the hook. The new tree is not live yet.
(
	mode="${1:-}"
	root=/opt/subconverter-extended
	dir=/etc/subconverter
	[ "$(readlink -f "$dir")" = "$dir" ] || exit 0
	[ "$(readlink -f "$root/base")" = "$root/base" ] || exit 0
	# The running updater has already verified its own build identity.
	# Incoming package hooks only know the common v1.16.1/v1.16.2 inventory.
	if [ "$mode" != --installed ]; then
		[ "${IPKG_NO_SCRIPT:-}" != 1 ] && [ -z "${IPKG_INSTROOT:-}" ] || exit 0
		info="$root/BUILD-INFO.json"
		[ -f "$info" ] && [ ! -L "$info" ] || exit 0
		case "$(jsonfilter -i "$info" -e '@.version')" in
			v1.16.1)
				[ "$(jsonfilter -i "$info" -e '@.revision')" = cc86ec5413c78220c5fc42ed395f056519cb66cf ] || exit 0
				;;
			v1.16.2) ;;
			*) exit 0 ;;
		esac
	fi
	umask 077
	failed=0

	# apk replaces package files even when pre-upgrade exits with an error.
	# Keep just the edits outside its file list. Hard links survive replacement
	# without allocating a second copy of the data on a nearly full overlay.
	rescue_edits() {
		[ "$(cat /usr/share/subconverter-extended/package-manager 2>/dev/null)" = apk ] || return 0
		[ "$(readlink -f "$source")" = "$source" ] || return 0
		rescue="$(mktemp -d "$root/.recovery-$section.XXXXXX")" || {
			rescue="$(mktemp -d "/tmp/subconverter-extended-recovery-$section.XXXXXX")" || {
				echo "Cannot create recovery directory for $source: $*" >&2
				return 0
			}
			echo "Temporary recovery only. Copy $rescue off the device before rebooting." >&2
		}
		for name in "$@"; do
			from="$source/$name"
			to="$rescue/$name"
			ln "$from" "$to" 2>/dev/null && continue
			# Different mounts or a filesystem without hard links.
			if [ -L "$from" ]; then
				cp -P "$from" "$to" && [ -L "$to" ] &&
					[ "$(readlink "$from")" = "$(readlink "$to")" ] && continue
			elif [ -f "$from" ]; then
				cp -P "$from" "$to" && [ ! -L "$to" ] && cmp "$from" "$to" && continue
			fi
			rm -f "$to" || :
			echo "Cannot back up $from before APK replacement." >&2
		done
		echo "Recover saved edits from $rescue before using the new $dir/$section." >&2
	}

	for section in base snippets; do
		source="$root/base/$section"
		link="$dir/$section"
		[ -L "$link" ] && [ "$(readlink "$link")" = "$source" ] || continue
		[ ! -L "$source" ] && [ -d "$source" ] || continue
		set --
		while read -r hash file; do
			[ "${file%%/*}" = "$section" ] || continue
			file="$root/base/$file"
			if [ -L "$file" ]; then
				set -- "$@" "${file##*/}"
			elif [ -f "$file" ]; then
				current="$(sha256sum "$file")" || current=
				[ "${current%% *}" = "$hash" ] || set -- "$@" "${file##*/}"
			fi
		done <<'FACTORY_HASHES'
@FACTORY_HASHES@
FACTORY_HASHES
		[ "$#" -gt 0 ] || continue

		# Keep the edited directory together for relative references. Leave
		# the original link intact until the private copy has been verified.
		saved="$(mktemp -d "$dir/.v1-$section.XXXXXX")" || {
			[ "$mode" != --installed ] || exit 1
			echo "Cannot save edits under $source: check free space in $dir. APK may replace these files: $*" >&2
			rescue_edits "$@"
			failed=1
			continue
		}
		if ! ucode -e '
			import * as fs from "fs";
			const source = ARGV[0], link = ARGV[1], saved = ARGV[2];
			const dest = saved + "/data";
			function identity(path) {
				let st = fs.lstat(path);
				if (!st) die("Missing path during resource migration: " + path);
				return sprintf("%d:%d:%d", st.dev.major, st.dev.minor, st.inode);
			}
			const original = identity(link), mount = identity(source), snapshot = identity(saved);
			const pending = [[source, dest]];
			function copyEntry(a, b) {
				let st = fs.lstat(a);
				if (!st) die("Missing resource: " + a);
				if (st.type == "directory") {
					push(pending, [a, b]);
				} else if (st.type == "link") {
					let target = fs.readlink(a);
					if (!target || !fs.symlink(target, b) || fs.readlink(b) != target)
						die("Cannot preserve link: " + a);
				} else if (st.type != "file") {
					warn("Skipping special file at its original location: " + a + "\n");
				} else {
					if (fs.lstat(b)) die("Unexpected migration destination: " + b);
					let rc = system(["cp", "-P", a, b]), copy = fs.lstat(b);
					// Release a truncated copy so ENOSPC here need not
					// prevent saving edits in the other directory.
					if (rc && copy && copy.type == "file" && copy.size < st.size &&
					    identity(saved) == snapshot && fs.realpath(b) == b)
						fs.unlink(b);
					if (rc || !copy || copy.type != "file" || system(["cmp", a, b]) != 0)
						die("Cannot preserve resource: " + a);
				}
			}
			while (length(pending)) {
				let pair = pop(pending), src = pair[0], dst = pair[1];
				let files = fs.lsdir(src);
				if (!files || !fs.mkdir(dst, 0700))
					die("Cannot preserve directory: " + src);
				// APK may replace shipped files even when this hook fails.
				// Save the identified edits before copying unrelated data.
				if (src == source)
					for (let i = 3; i < length(ARGV); i++)
						copyEntry(src + "/" + ARGV[i], dst + "/" + ARGV[i]);
				for (let file in files) {
					let b = dst + "/" + file;
					if (!fs.lstat(b))
						copyEntry(src + "/" + file, b);
				}
			}
			if (!fs.symlink(dest, saved + "/link") ||
			    identity(link) != original || fs.readlink(link) != source ||
			    identity(source) != mount || identity(saved) != snapshot ||
			    fs.realpath(source) != source || fs.realpath(saved) != saved ||
			    !fs.rename(saved + "/link", link))
				die("Cannot switch resource directory: " + link);
		' -- "$source" "$link" "$saved" "$@"; then
			[ "$mode" != --installed ] || exit 1
			# The partial copy can be the only surviving edited data.
			echo "Migration failed for $source. Check free space and recover edits from $saved/data. APK may continue." >&2
			rescue_edits "$@"
			failed=1
			continue
		fi
		echo "Preserved edited OpenWrt resources at $saved/data via $link" >&2
	done
	exit "$failed"
)
