import unittest
from datetime import datetime,timezone,timedelta
from scripts.pages_fixed_control import parse,schedule_age,scheduled_control,LEGACY_SOURCE,PREFIX
from scripts.pages_fixed_hourly import marker,approved_projection
from scripts.pages_release_admission import w01_inventory
class HourlyTest(unittest.TestCase):
    def test_versioned_templates_not_arbitrary(self):
        for version,count in (("0.3.0",7),("0.4.0",9),("0.5.0",17)):
            self.assertEqual(len(w01_inventory({"version":version})),count)
        with self.assertRaises(ValueError):w01_inventory({"version":"0.6.0"})
    def test_manual_target_and_schedule_time(self):
        sha="a"*40
        self.assertEqual(parse(f"{PREFIX} SYNC TARGET=W01 GOV={sha} OWNING={sha} CONTROL={sha}")[0],"sync")
        with self.assertRaises(ValueError):parse(f"{PREFIX} SYNC TARGET=D01 GOV={sha} OWNING={sha} CONTROL={sha}")
        now=datetime.now(timezone.utc)
        schedule_age({"created_at":now.isoformat()},now)
        with self.assertRaises(ValueError):schedule_age({"created_at":(now-timedelta(seconds=3601)).isoformat()},now)
    def test_exact_approved_projection_and_issued_identity(self):
        line="S03_W01_PROJECTION_BLOBS="+"a"*40
        approved_projection(line,line,["a"*40])
        for current,policy in (("",line),(line,"")):
            with self.assertRaises(ValueError):approved_projection(current,policy,["a"*40])
        q={"source":"a"*40,"tree":"b"*40,"release":"1","asset":"2","sha256":"c"*64}
        self.assertEqual(marker(q),"S03_W01_DEPLOYED_TEMPLATE="+":".join(q.values()))

    def test_independent_app_schedule_and_no_double_writer(self):
        sha="a"*40
        legacy="S03_W01_HOURLY_ROUTER_ACTIVE=YES"
        current="S03_WEB01_APP_HOURLY_CONTROL="+sha
        self.assertEqual(scheduled_control(""),(None,None))
        self.assertEqual(scheduled_control(legacy),("W01",LEGACY_SOURCE))
        self.assertEqual(scheduled_control(current),("W01_APP",sha))
        for bad in (legacy+"\n"+current,current+"\n"+current,"S03_WEB01_APP_HOURLY_CONTROL="+LEGACY_SOURCE):
            with self.assertRaises(ValueError):scheduled_control(bad)
        self.assertEqual(parse(f"{PREFIX} SYNC TARGET=W01_APP GOV={sha} OWNING={sha} CONTROL={sha}")[0],"sync")
        with self.assertRaises(ValueError):parse(f"{PREFIX} SYNC TARGET=W01_DEV GOV={sha} OWNING={sha} CONTROL={sha}")
