import re,json,argparse

def read_json(fp):
    with open(fp, 'r') as data_file:
        data = json.load(data_file)
        data_file.close()
        return data

def createdict(conf_lines):
    temp = {}
    for l in conf_lines:
        s = re.match(r'^CONFIG.*',l,re.M|re.I)
        if s:
            #FIXME: presenlty matches, splits and strips string
            l = s.group().split('=',1)
            temp[l[0]] = l[1].strip(' \"\'')
    return temp

def read_sysconf(sysconf_file):
    lines = []
    with open(sysconf_file) as sysconf:
        lines = sysconf.readlines()
        sysconf.close()
    sysconf = createdict(lines)
    for key in list(sysconf.keys()):
        sysconf[key]=re.sub(r'^y$','1',sysconf[key])
        sysconf[key]=re.sub(r'^n$','0',sysconf[key])
    return sysconf

def get_sysconf_value(value,sysconf_data):
    if value in sysconf_data.keys():
        return sysconf_data[value]
    else:
        val = '0' if re.search(r'CONFIG_SUBSYSTEM',value) else value
        return val

def extract_data(data_key,data_keyvalue):
    assign=data_keyvalue[0]
    macro=data_keyvalue[1]
    value=data_keyvalue[2]
    sysconf_data=read_sysconf(sysconf_file)
    if macro[:1] == "!":
        key_value=get_sysconf_value(macro[1:],sysconf_data)
        macro = '0' if key_value == '1' else '1'
    else:
        macro=get_sysconf_value(macro,sysconf_data)
    value=get_sysconf_value(value,sysconf_data)

    if macro == '1':
       data_key=data_key.replace('${MACHINE}',machine_name)
       value=value.replace('${PROOT}',proot).replace('$PROOT',proot)
       cfg_data.write(data_key + ' ' + assign + ' "' + value + '"\n')

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("proot",
                    help=(" Path for build directory")
                    )
    parser.add_argument("arch",
                    help=(" Specify xilix_arch name")
                    )
    parser.add_argument("datafile",
                    help=(" input json data file Required")
                    )
    parser.add_argument("outfile",
                    help=(" Output file name Required")
                    )
    parser.add_argument("machine",
                    help=(" Specify machine name")
                    )

    args = parser.parse_args()
    global machine_name
    global proot
    proot = args.proot
    xilinx_arch = args.arch
    cfg_file = args.outfile
    json_file = args.datafile
    machine_name = args.machine
    sysconf_file = proot + "/project-spec/configs/config"

    json_data=read_json(json_file)
    cfg_data=open(cfg_file,"a+")

    #default components
    targets=list(json_data['default'].keys())
    targets+=list(json_data[xilinx_arch].keys())

    #get unique key values
    unique_ta=[]
    for target in targets:
        if target not in unique_ta:
            unique_ta.append(target)

    #read key values
    for target in unique_ta:
        cfg_data.write('\n#' + target + ' variables\n')
        if target in list(json_data['default'].keys()):
            for data in list(json_data['default'][target]):
                extract_data(data,json_data['default'][target][data])

        if target in list(json_data[xilinx_arch].keys()):
            for data in list(json_data[xilinx_arch][target]):
                extract_data(data,json_data[xilinx_arch][target][data])
    cfg_data.write('\n')
    cfg_data.close()
