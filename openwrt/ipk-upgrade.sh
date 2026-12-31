# Embedded in the IPK hooks. opkg runs the *old* prerm before the new
# preinst, then the old postrm removes /tmp/subconverter-extended.
if [ "${PKG_UPGRADE:-}" = 1 ] && [ -z "${IPKG_INSTROOT:-}" ] && [ "${IPKG_NO_SCRIPT:-}" != 1 ]; then
	ipk_service=/etc/init.d/subconverter-extended
	ipk_snapshot=/tmp/subconverter-extended/ipk-upgrade
	ipk_state=/var/run/subconverter-extended-ipk-upgrade
	if [ "$ipk_hook" = prerm ]; then
		# The target may be an older version whose preinst does not know
		# this package. Protect edits before stopping the active service.
		/usr/libexec/subconverter-extended-update preserve-resources
		/usr/libexec/subconverter-extended-runtime-dir
		ipk_running=false
		if "$ipk_service" running >/dev/null 2>&1; then
			ipk_running=true
		fi
		(umask 077; printf '%s:%s\n' "$PPID" "$ipk_running" > "$ipk_snapshot")
	else
		if [ "$ipk_hook" = preinst ]; then
			# Only a package that understands the snapshot carries it past
			# postrm. Downgrading to v1.16.1 leaves no state for a later upgrade.
			rm -f "$ipk_state"
			if [ -f "$ipk_snapshot" ] && [ ! -L "$ipk_snapshot" ] &&
			   [ -O "$ipk_snapshot" ] && /usr/libexec/subconverter-extended-runtime-dir; then
				mv "$ipk_snapshot" "$ipk_state"
			fi
		fi
		# Only accept a snapshot from this opkg process. v1.16.1 had no
		# snapshot, and a process still exiting cannot tell us the old
		# state. Respect its boot links instead of starting a disabled service.
		case "$(cat "$ipk_state" 2>/dev/null || :)" in
			"$PPID:true") ipk_running=true ;;
			"$PPID:false") ipk_running=false ;;
			*) if "$ipk_service" enabled; then ipk_running=true; else ipk_running=false; fi ;;
		esac
		if [ "$ipk_hook" = preinst ]; then
			# If resource migration aborts, opkg keeps the old files but
			# does not restart the service it stopped in prerm.
			ipk_restore_on_failure() {
				[ "$?" -ne 0 ] || return 0
				rm -f "$ipk_state"
				[ "$ipk_running" != true ] || "$ipk_service" start
			}
			trap ipk_restore_on_failure EXIT
			ipk_wait=0
			while "$ipk_service" running >/dev/null 2>&1; do
				ipk_wait=$((ipk_wait + 1))
				[ "$ipk_wait" -lt 40 ] || exit 1
				sleep 1
			done
		else
			rm -f "$ipk_state"
			[ "$ipk_running" = true ] || export SUBCONVERTER_IPK_SKIP_START=1
		fi
	fi
fi
