import sys
import os
import re
import subprocess

def get_fragmentcfg_path(config_arg):
  fragment_path = ''
  cmd="bitbake " + config_arg + " -c diffconfig"
  print("[INFO] %s" % (cmd))
  p = subprocess.Popen(cmd,shell=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  out,err = p.communicate()
  if  err:
    print("ERROR: %s" % (err))
    sys.exit(2)
  print(out.decode("utf-8"))
  for line in out.decode("utf-8").splitlines() :
    if re.search("fragment.cfg",line):
      fragment_path = line.replace(' ','')
  return fragment_path

def generate_bbappend(config_arg,bblayer_path,fragment_path):
    print("generate_bbappend %s %s" % (fragment_path,bblayer_path))
    cmd="recipetool appendsrcfile -wW "+ bblayer_path + " " + config_arg + " " + fragment_path
    print("[INFO] %s" % (cmd))
    p = subprocess.Popen(cmd,shell=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    for line in p.stdout:
        if not re.search("WARNING:", line.decode("utf-8")):
            print(line.decode("utf-8").rstrip())
    return

def get_value_from_key(file, key):
    f = open(file, "r")
    for line in f:
        if key in line:
            if '=' in line:
                value = line.split('=')[1]
                value = value.strip('\n').replace('\"','')
                f.close()
                return value
            else:
                f.close()
                return

def append_files(srcfile,dstfile):
# srcfile content will added to dstfile
    try:
        dst = open(dstfile, 'a+')
        src = open(srcfile, 'r')
        dst.write(src.read())
        dst.close()
        src.close()
    except:
        pass

def get_file_size(file_path):
    if os.path.isfile(file_path):
        file_info = os.stat(file_path)
        return file_info.st_size

def highest_powerof2(file_path):
    file_size=get_file_size(file_path)
    if isinstance(file_size, float):
        size_=int(file_size) + 1
    else:
        size_=file_size

    if not size_ & (size_ - 1) == 0 and size_ > 0:
        import math
        p = int(math.log(size_, 2)) + 1
        return int(pow(2, p))
    else:
        return size_

def mkdir(folderpath,silent_discard = True):
    is_successful = False
    try:
        if os.path.exists(folderpath): is_successful = True
        else:
            if not silent_discard: print("INFO: Creating %s directory" %folderpath)
            os.makedirs(folderpath)
            is_successful = True
    except:
        pass

    if not is_successful:
        print ("Unable to create %s directory " %folderpath)
        sys.exit(1)
