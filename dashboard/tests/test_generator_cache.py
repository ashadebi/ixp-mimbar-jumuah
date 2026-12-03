import ast, pathlib, shutil, tempfile, unittest
from unittest.mock import Mock
import yaml
class CachePreparationTests(unittest.TestCase):
 def test_missing_and_existing_cache_for_both_locations(self):
  source=pathlib.Path('/app/dashboard/server.py').read_text()
  fn=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name=='generate_job')
  for loc in ['sub','ag']:
   for seeded in [False,True]:
    with self.subTest(loc=loc,seeded=seeded), tempfile.TemporaryDirectory() as tmp:
     base=pathlib.Path(tmp);src=base/('arouteserver-'+loc);src.mkdir();(src/'templates').mkdir()
     for name in ['bogons.yml','log.ini']:(src/name).write_text('')
     (src/'arouteserver.yml').write_text('cfg_dir: /old\ncache_dir: /old/cache\ncfg_bogons: /old/bogons.yml\ntemplates_dir: /old/templates\n')
     if seeded:(src/'cache').mkdir();(src/'cache'/'real-seed').write_text('preserved-test-fixture')
     before={str(p.relative_to(src)):p.read_bytes() for p in src.rglob('*') if p.is_file()}
     reached=[]
     def stop_at_generator(args,**kwargs):
      work=base/'builds'/'test';opts=yaml.safe_load((work/'arouteserver.yml').read_text())
      self.assertTrue((work/'cache').is_dir())
      for key,name in [('cfg_dir',''),('cache_dir','cache'),('cfg_bogons','bogons.yml'),('templates_dir','templates')]:self.assertEqual(opts[key],str(work/name) if name else str(work))
      if seeded:self.assertEqual((work/'cache'/'real-seed').read_text(),'preserved-test-fixture')
      reached.append(True);raise RuntimeError('intentional stop before network generator')
     env={'DATA':base,'SOURCE':base,'ROOT':base,'generator':lambda:'/usr/local/bin/arouteserver','parsed':lambda *a:({'cfg':{}},{}),'shutil':shutil,'yaml':yaml,'run':stop_at_generator,'update_job':Mock(),'audit':Mock()}
     exec(compile(ast.Module(body=[fn],type_ignores=[]),'<generate_job>','exec'),env)
     env['generate_job']('test',{'source':loc,'general':'','clients':''},{'router_id':'192.0.2.1'},'test')
     self.assertEqual(reached,[True]);self.assertEqual(before,{str(p.relative_to(src)):p.read_bytes() for p in src.rglob('*') if p.is_file()})
if __name__=='__main__':unittest.main(verbosity=2)
