#!/bin/sh
set -e

# Save local edits before opkg/apk replaces the installed resources.
# Embed the inventory in the hook. The new tree is not live yet.
(
	mode="${1:-}"
	root=/opt/subconverter-extended
	[ "$(readlink -f "$root/base")" = "$root/base" ] || exit 0
	# The installed updater embeds its own inventory. Incoming hooks see
	# the *previous* package before extraction. New packages ship the same
	# hashes as data so manual upgrades do not need a version allowlist.
	inventory="$(cat <<'FACTORY_HASHES'
@FACTORY_HASHES@
FACTORY_HASHES
)"
	legacy=
	if [ "$mode" != --installed ]; then
		[ "${IPKG_NO_SCRIPT:-}" != 1 ] && [ -z "${IPKG_INSTROOT:-}" ] || exit 0
		info="$root/BUILD-INFO.json"
		[ -f "$info" ] && [ ! -L "$info" ] || exit 0
		installed="$root/BASE-RESOURCES.sha256"
		if [ -s "$installed" ] && [ ! -L "$installed" ]; then
			inventory="$(cat "$installed")"
		else
			legacy="$(jsonfilter -i "$info" -e '@.version')"
			case "$legacy" in
				v1.16.1)
					[ "$(jsonfilter -i "$info" -e '@.revision')" = cc86ec5413c78220c5fc42ed395f056519cb66cf ] || exit 0
					;;
				v1.8.*|v1.9.*|v1.1[0-6].*) ;;
				*) exit 0 ;;
			esac
		fi
	fi
	umask 077
	failed=0

	# apk replaces package files even when pre-upgrade exits with an error.
	# Keep just the edits outside its file list. Hard links survive replacement
	# without allocating a second copy of the data on a nearly full overlay.
	rescue_edits() {
		[ "$mode" = --apk ] || return 0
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

	preserve_section() {
		source="$root/base/$section"
		link="$dir/$section"
		[ -L "$link" ] && [ "$(readlink "$link")" = "$source" ] || return 0
		[ ! -L "$source" ] && [ -d "$source" ] || return 0
		set --
		while read -r hash file; do
			[ "${file%%/*}" = "$section" ] || continue
			case "${file#*/}" in ''|.|..|*/*) exit 1 ;; esac
			# All v1.9.7 through v1.16.5 packages share the embedded
			# factory files. Account for earlier originals, including
			# transitions where only a single template changed.
			case "$legacy" in
				v1.8.*|v1.9.[0-6])
					case "$file" in
						base/quanx.conf) hash=890c5881f65dfa1d1db05b7437fded47ed55144ec127a4aed495cc084141e170 ;;
						snippets/groups.toml) hash=b39614f3e72e45340a917fc8973c2788cdc8dde0d9c02910f65c10af4d491d76 ;;
						snippets/groups.txt) hash=d2659d1e6ec586d5e83dc5227fcb3deafbd0d5950dd5dbed94750ab329df66c3 ;;
						snippets/groups_forcerule.toml) hash=0bf737ed1f7a5463be4316dc2fcac4c79a2467d356abe0ee0316da6487c4b4d8 ;;
						snippets/groups_forcerule.txt) hash=9b725388b841427a5cbdd5a6f944d933e453c9b40dd735803e5e20acb03fdcad ;;
					esac
					case "$legacy/$file" in
						v1.9.6/base/all_base.tpl) hash=cd4ad07b78b1492914198bde106a9ca61bbe8813b008691cce2f715a5c55f469 ;;
						v1.9.5/base/all_base.tpl) hash=3860cefcd73ed6b099ac031c702a1b72425d1b617eac56c4554b4bb9d0d97bcf ;;
						*/base/all_base.tpl) hash=b0c2c2abb0a614d93602acf6caf7f1988b5979b1a15db52250d6754ba6e91a31 ;;
						v1.9.5/base/singbox.json) hash=013cf92b8b9bf3e4c2b62b921366219cff64edec52beec9d2911a449e59095af ;;
						v1.8.*/base/singbox.json|v1.9.[0-4]/base/singbox.json) hash=653767ac0a00688e830a33e6ac9d513531496410c0a1660eb581d59c4feafa32 ;;
						v1.8.*/base/stash.yaml|v1.9.[0-3]/base/stash.yaml) hash=632edf4e1947803ca5dbcf3d9879ef272dddc3a8b998d38f7f3db6eb0b998395 ;;
					esac
					;;
			esac
			file="$root/base/$file"
			if [ -L "$file" ]; then
				set -- "$@" "${file##*/}"
			elif [ -f "$file" ]; then
				current="$(sha256sum "$file")" || current=
				[ "${current%% *}" = "$hash" ] || set -- "$@" "${file##*/}"
			fi
		done <<FACTORY_HASHES
$inventory
FACTORY_HASHES
		[ "$#" -gt 0 ] || return 0

		# Keep the edited directory together for relative references. Leave
		# the original link intact until the private copy has been verified.
		saved="$(mktemp -d "$dir/.v1-$section.XXXXXX")" || {
			[ "$mode" != --installed ] || exit 1
			echo "Cannot save edits under $source: check free space in $dir. APK may replace these files: $*" >&2
			rescue_edits "$@"
			failed=1
			return 0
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
			return 0
		fi
		echo "Preserved edited OpenWrt resources at $saved/data via $link" >&2
	}

	# Pre-install hooks run before the new directory helper is available.
	# A rollback may leave live resource links in both directories.
	for config in /etc/subconverter-extended /etc/subconverter; do
		[ -d "$config" ] || continue
		dir="$(readlink -f "$config")" || continue
		if [ "$dir" != "$config" ]; then
			# Some v1 installations put the entire configuration on external
			# storage. Only migrate the known resource links beneath a path
			# controlled by root. Keep the configuration symlink itself intact.
			case "$dir" in /|"$root"/*) continue ;; esac
			parent="$dir"
			while [ -n "$parent" ]; do
				[ -O "$parent" ] || continue 2
				permissions="$(LC_ALL=C ls -ldn "$parent")" || continue 2
				case "$permissions" in ?????w*|????????w*) continue 2 ;; esac
				parent="${parent%/*}"
			done
		fi
		for section in base snippets; do
			preserve_section
		done
	done
	exit "$failed"
)
