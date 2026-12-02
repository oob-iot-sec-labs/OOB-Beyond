"""Restricted, bounded discovery of guest TCP listener owners (no target requests)."""

import re
import shlex
import uuid


class GuestServiceDiscovery:
    def __init__(self, runtime):
        self.runtime = runtime

    def discover(self, session_id, port=None, service=None):
        if not re.fullmatch(r"emu-[0-9a-f]{12}", str(session_id)):
            raise ValueError("Invalid emulation session")
        if port is not None and (type(port) is not int or not 1 <= port <= 65535):
            raise ValueError("Invalid TCP port")
        if service is not None and (not isinstance(service, str) or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", service)):
            raise ValueError("Service must be an exact process/executable basename")
        if port is None and service is None:
            raise ValueError("A port or service is required")
        token = "OOBDISC_" + uuid.uuid4().hex
        # A single bounded guest command: no shell or guest paths are supplied by the caller.
        script = r'''
starttime() {
 s=$(cat /proc/"$1"/stat 2>/dev/null) || return 1
 s=${s##*) }; set -- $s; [ "$#" -ge 20 ] || return 1
 shift 19; printf '%s' "$1"
}
incomplete=0
inodes=''
if [ -n '@PORT@' ]; then
 [ -r /proc/net/tcp ] || exit 1
 tables=/proc/net/tcp
 [ ! -e /proc/net/tcp6 ] || { [ -r /proc/net/tcp6 ] || exit 1; tables="$tables /proc/net/tcp6"; }
 inodes=$(awk 'NR > 8192 { print "LIMIT"; exit } $4 == "0A" { split($2,a,":"); if (toupper(a[2]) == "@HEX@") print $10 }' $tables) || exit 1
 case "$inodes" in *LIMIT*) incomplete=1;; esac
fi
count=0
fds=0
matches=0
for proc in /proc/[0-9]*; do
 count=$((count + 1))
 [ "$count" -le 2048 ] || { incomplete=1; break; }
 pid=${proc##*/}
 [ "$pid" -ge 2 ] || continue
 birth=$(starttime "$pid") || continue
 name=$(cat "$proc/comm" 2>/dev/null) || { incomplete=1; continue; }
 if [ -n '@SERVICE@' ] && [ "$name" != '@SERVICE@' ]; then
  exe=$(readlink "$proc/exe" 2>/dev/null)
  [ "${exe##*/}" = '@SERVICE@' ] || continue
 fi
 if [ -n '@PORT@' ]; then
  owner=0
  [ -r "$proc/fd" ] && [ -x "$proc/fd" ] || { incomplete=1; continue; }
  for fd in "$proc"/fd/*; do
   [ -L "$fd" ] || continue
   fds=$((fds + 1))
   [ "$fds" -le 4096 ] || { incomplete=1; break; }
   link=$(readlink "$fd" 2>/dev/null) || { incomplete=1; continue; }
   case "$link" in
    socket:\[*\]) inode=${link#socket:[}; inode=${inode%]}
     for candidate in $inodes; do [ "$inode" != "$candidate" ] || owner=1; done;;
   esac
   [ "$owner" = 0 ] || break
  done
  [ "$owner" = 1 ] || continue
 fi
 [ "$(starttime "$pid")" = "$birth" ] || { incomplete=1; continue; }
 matches=$((matches + 1))
 [ "$matches" -le 64 ] || { incomplete=1; break; }
 # Encode potentially hostile process names; never interpret them as shell text.
 encoded=$(printf '%s' "$name" | head -c 64 | base64 | tr -d '\n')
 printf '\n@TOKEN@:ROW:%s:%s:%s\n' "$pid" "$birth" "$encoded"
done
printf '\n@TOKEN@:DONE:%s\n' "$incomplete"
'''.replace("@PORT@", str(port or "")).replace("@HEX@", f"{port:04X}" if port else "").replace("@SERVICE@", service or "").replace("@TOKEN@", token)
        # The guest transport already applies a bounded command timeout.  Do not
        # require the optional BusyBox `timeout` applet, and report the exact
        # missing applets so a real guest limitation is diagnosable.
        command = f'''missing=''
for tool in cat awk readlink head base64 tr; do
 command -v "$tool" >/dev/null 2>&1 || missing="${{missing}}${{missing:+,}}$tool"
done
if [ -n "$missing" ]; then
 printf '\\n{token}:DEPENDENCY:%s\\n' "$missing"
 exit 0
fi
sh -c {shlex.quote(script)}'''
        result = {"status": "FAILED", "session_id": session_id, "port": port,
                  "service": service, "candidates": [], "limitations": [
                      "Snapshot only; process identity must be rechecked before attaching.",
                      "TCP listeners in the guest network namespace only; service matching is exact."]}
        try:
            raw = self.runtime.guest(session_id, command)
            output = raw.get("output", "")
            if len(output) > 128 * 1024:
                result["error"] = "Discovery transport exceeded output limit"
                return result
            dependency = re.search(r"^" + token + r":DEPENDENCY(?::([A-Za-z0-9_,.-]+))?\r?$", output, re.M)
            if dependency:
                result["status"] = "NEEDS_DEPENDENCIES"
                result["missing_dependencies"] = ((dependency[1] or "").split(",")
                                                     if dependency[1] else [])
                return result
            done = re.search(r"^" + token + r":DONE:([01])\r?$", output, re.M)
            if raw.get("exit_code") != 0 or not done:
                result["error"] = "Discovery failed or timed out before completing"
                return result
            import base64
            rows = re.findall(r"^" + token + r":ROW:(\d+):(\d+):([A-Za-z0-9+/=]*)\r?$", output, re.M)
            if len(rows) != len(re.findall(r"^" + token + r":ROW:", output, re.M)):
                raise ValueError("Malformed process record")
            if len(rows) > 64:
                raise ValueError("Too many discovery candidates")
            seen = set()
            for pid, birth, name in rows:
                pid, birth = int(pid), int(birth)
                if not 2 <= pid <= 4194304 or birth < 0 or pid in seen:
                    raise ValueError("Invalid or duplicate process identity")
                seen.add(pid)
                decoded = base64.b64decode(name, validate=True)
                if len(decoded) > 64:
                    raise ValueError("Oversized process name")
                result["candidates"].append({"pid": pid, "starttime": birth,
                                             "service": decoded.decode(errors="replace"), "port": port})
            result["truncated"] = done[1] == "1"
            result["status"] = ("INCOMPLETE" if result["truncated"] else
                                "NOT_FOUND" if not rows else "FOUND" if len(rows) == 1 else "AMBIGUOUS")
        except Exception as error:
            result.update(status="FAILED", error=str(error)[:512], candidates=[])
        return result
