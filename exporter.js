// Runs INSIDE Packet Tracer as a Script Module. Copies the server's Syslog table to Windows.
var SERVER = "Syslog- NTP - AAA";                  // EXACT device name in your topology
var OUT = "C:/IDS/syslog_export.json";
var timer = null;

function val(obj, name) {                           // value may be a property or a method
    var v = obj[name];
    if (typeof v === "function") v = obj[name]();
    return v === undefined || v === null ? "" : String(v);
}

function exportLogs() {
    try {
        var list = ipc.network().getDevice(SERVER).getProcess("SyslogServer").getAllEntries();
        var n = typeof list.size === "function" ? list.size() : list.length;
        var rows = [];
        for (var i = 0; i < n; i++) {
            var e = typeof list.at === "function" ? list.at(i) : list[i];
            rows.push({time: val(e, "dateTime"), source: val(e, "hostIpAddress"),
                       priority: val(e, "priority"), message: val(e, "message")});
        }
        var ok = ipc.systemFileManager().writePlainTextToFile(OUT, JSON.stringify({entries: rows}));
        if (!ok) dprint("Could not write " + OUT);
    } catch (err) {
        dprint("Export error: " + err);
    }
}

function main() { timer = setInterval(exportLogs, 2000); dprint("Exporter started"); }
function cleanUp() { if (timer !== null) clearInterval(timer); }
