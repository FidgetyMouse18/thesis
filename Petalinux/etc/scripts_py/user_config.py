import sys
import os
import re
import getopt
import subprocess
import datetime
scripts_path = os.path.dirname(os.path.realpath(__file__))
lib_path = scripts_path + '/../libs'
sys.path = sys.path + [lib_path]
import petalinuxcorelibs

def config_handler(proot,config_arg):
  fragment_path = petalinuxcorelibs.get_fragmentcfg_path(config_arg)
  timestamp = datetime.datetime.now().replace(second=0, microsecond=0)
  timestamp = str(timestamp)
  timestamp = timestamp.replace(' ','-').replace(':','-')
  user_fragmentcfg = "user_"+ timestamp + ".cfg"
  bblayer_path = proot + "/project-spec/meta-user/"
  if fragment_path and not fragment_path.isspace() and os.path.getsize(fragment_path) > 0:
    user_fragmentcfg_path = fragment_path.replace("fragment.cfg",str(user_fragmentcfg))
    os.rename(fragment_path , user_fragmentcfg_path)
    fragment_path = user_fragmentcfg_path
    petalinuxcorelibs.generate_bbappend(config_arg,bblayer_path,fragment_path)
  return

def parse_args(argv):
  config_arg = argv[0]
  PROOT = argv[1]
  config_handler(PROOT,config_arg)
  return

parse_args(sys.argv[1:])
