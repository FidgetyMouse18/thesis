# Some simple make functions to drive our lovely build logging system

ifdef PV
  ifeq ("$(origin PV)", "command line")
    ifeq ($(PV),1)
      $(warn PV=1)
      LOGLEVEL:=WARN
    else
      ifeq ($(PV),2)
        LOGLEVEL:=INFO_1
      else
        LOGLEVEL:=ALL
      endif
    endif
    Q:=
  endif
endif

ifndef LOGLEVEL
  LOGLEVEL:=INFO_0
endif

PATH := $(PETALINUX)/etc/logging:$(PATH)

export LOGLEVEL

# Output an info string
# usage $(call do_info,"Hello, world",level)
do_info = \
	level=$(2); \
	if [ -z "$${level}" ]; then \
		level=0; \
	fi; \
	echo $(1) | log_progress INFO $${level}

do_error = \
	echo $(1) | log_progress ERROR

# Execute a command, and log it
# Note we explicity run this in a bash subshell, to avoid
# problems on ubuntu where SHELL=/bin/sh==dash
#
# usage $(call do_step,cmd_to_execute)
do_step = bash -c "\
	on_error () {		\
		exit -1;	\
	};			\
	trap on_error ERR;	\
	set -E;			\
	set -o pipefail;	\
	eval $(1) 2>&1 | log_progress ALL"
