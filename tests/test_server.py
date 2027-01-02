"""Unit test per parse() e assess() di SmartGuard con fixture smartctl -j."""
import time

import server


def attr(i, name, raw=0, value=100, failed=None):
    a = {"id": i, "name": name, "value": value, "raw": {"value": raw}}
    if failed:
        a["when_failed"] = failed
    return a


HDD = {
    "model_name": "ST4000DM000-2AE1",
    "serial_number": "Z301AAAA",
    "rotation_rate": 7200,
    "user_capacity": {"bytes": 4000787030016},
    "temperature": {"current": 41},
    "power_on_time": {"hours": 20000},
    "smart_status": {"passed": True},
    "ata_smart_attributes": {"table": [
        attr(5, "Reallocated_Sector_Ct"),
        attr(197, "Current_Pending_Sector"),
        attr(199, "UDMA_CRC_Error_Count"),
    ]},
}

SSD = {
    "model_name": "SSD 860 EVO 500GB",
    "serial_number": "S3XYBBBB",
    "rotation_rate": 0,
    "user_capacity": {"bytes": 500107862016},
    "temperature": {"current": 35},
    "power_on_time": {"hours": 9000},
    "smart_status": {"passed": True},
    "ata_smart_attributes": {"table": [
        attr(177, "Wear_Leveling_Count", value=90),
        attr(5, "Reallocated_Sector_Ct"),
    ]},
}

NVME = {
    "model_name": "Samsung SSD 980 1TB",
    "serial_number": "S64NCCCC",
    "user_capacity": {"bytes": 1000204886016},
    "temperature": {"current": 38},
    "power_on_time": {"hours": 3000},
    "smart_status": {"passed": True},
    "nvme_smart_health_information_log": {
        "critical_warning": 0, "media_errors": 0,
        "available_spare": 100, "available_spare_threshold": 10,
        "num_err_log_entries": 2, "unsafe_shutdowns": 15,
        "percentage_used": 7,
    },
}


def test_parse_hdd():
    d = server.parse("/dev/sda", HDD)
    assert d["kind"] == "HDD"
    assert d["serial"] == "Z301AAAA"
    assert d["temp"] == 41
    assert d["m"]["5"] == 0 and d["m"]["197"] == 0 and d["m"]["199"] == 0


def test_parse_ssd_wear_from_attr():
    d = server.parse("/dev/sdb", SSD)
    assert d["kind"] == "SSD"
    assert d["wear"] == 10  # 100 - value(177)


def test_parse_nvme():
    d = server.parse("/dev/nvme0", NVME)
    assert d["kind"] == "NVMe"
    assert d["wear"] == 7
    assert d["m"]["unsafe_shutdowns"] == 15


def test_parse_serial_fallback_to_dev():
    j = {**HDD, "serial_number": None}
    assert server.parse("/dev/sdz", j)["serial"] == "/dev/sdz"


def test_assess_healthy_disk():
    d = server.parse("/dev/sda", HDD)
    a = server.assess(d, [])
    assert a["score"] == 0 and a["level"] == "buono" and a["why"] == []


def test_assess_smart_failed_is_critical():
    d = server.parse("/dev/sda", {**HDD, "smart_status": {"passed": False}})
    assert server.assess(d, [])["level"] == "critico"


def test_assess_pending_sectors():
    j = {**HDD, "ata_smart_attributes": {"table": [
        attr(5, "Reallocated_Sector_Ct"), attr(197, "Current_Pending_Sector", raw=4)]}}
    a = server.assess(server.parse("/dev/sda", j), [])
    assert a["level"] == "attenzione"
    assert ["w_197", 4] in a["why"]


def test_assess_growing_counter_in_history():
    d = server.parse("/dev/sda", {**HDD, "ata_smart_attributes": {"table": [
        attr(5, "Reallocated_Sector_Ct", raw=10)]}})
    old = {"m": {"5": 4}, "wear": None}
    hist = [(time.time() - 86400, old)]
    a = server.assess(d, hist)
    assert ["growing", "5"] in a["why"]


def test_assess_wear_and_eta_not_negative():
    n = {**NVME["nvme_smart_health_information_log"], "percentage_used": 110}
    d = server.parse("/dev/nvme0", {**NVME, "nvme_smart_health_information_log": n})
    hist = [(time.time() - 40 * 86400, {"m": {}, "wear": 90})]
    a = server.assess(d, hist)
    assert a["eta_days"] == 0  # wear > 100%: nessun valore negativo


def test_assess_nvme_spare_exhausted():
    n = {**NVME["nvme_smart_health_information_log"],
         "available_spare": 5, "available_spare_threshold": 10}
    d = server.parse("/dev/nvme0", {**NVME, "nvme_smart_health_information_log": n})
    a = server.assess(d, [])
    assert a["score"] == 50 and ["spare"] in a["why"]


def test_assess_hot_hdd():
    lim = server.CFG["temp"]["hdd"]
    d = server.parse("/dev/sda", {**HDD, "temperature": {"current": lim + 5}})
    a = server.assess(d, [])
    assert ["temp", lim + 5] in a["why"]


def test_assess_respects_custom_levels(monkeypatch):
    d = server.parse("/dev/sda", {**HDD, "ata_smart_attributes": {"table": [
        attr(197, "Current_Pending_Sector", raw=4)]}})
    assert server.assess(d, [])["level"] == "attenzione"  # score 35
    monkeypatch.setitem(server.CFG["levels"], "critico", 30)
    assert server.assess(d, [])["level"] == "critico"


def test_parse_attrs_table():
    d = server.parse("/dev/sda", HDD)
    cols = {a[0] for a in d["attrs"]}
    assert {5, 197, 199} <= cols
    nvme = server.parse("/dev/nvme0", NVME)
    names = {a[1] for a in nvme["attrs"]}
    assert "percentage_used" in names


def test_notify_if_changed():
    worse = server.notify_if_changed({"level": "buono"}, {"level": "critico"})
    rec = server.notify_if_changed({"level": "critico"}, {"level": "buono"})
    same = server.notify_if_changed({"level": "attenzione"}, {"level": "attenzione"})
    partial = server.notify_if_changed({"level": "critico"}, {"level": "attenzione"})
    new_disk = server.notify_if_changed({}, {"level": "buono"})
    assert worse == "alert" and rec == "recovery"
    assert same is None and partial is None and new_disk is None


def test_fetch_returns_error_dict_without_smartctl():
    smartctl = server.SMARTCTL
    server.SMARTCTL = None
    try:
        dev, typ, j = server.fetch("/dev/sda", None)
        assert dev == "/dev/sda" and "model_name" not in j
        assert j["smartctl"]["exit_status"] == 2
    finally:
        server.SMARTCTL = smartctl


def test_run_without_smartctl_returns_error():
    smartctl = server.SMARTCTL
    server.SMARTCTL = None
    try:
        r = server.run("--scan-open")
        assert r["smartctl"]["exit_status"] == 2
    finally:
        server.SMARTCTL = smartctl
