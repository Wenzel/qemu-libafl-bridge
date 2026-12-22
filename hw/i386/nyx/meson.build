# libxdc and the capstone it links against are not packaged: run configure with
# LIBRARY_PATH=<libxdc>:<capstone> and --extra-cflags='-I<libxdc> -I<capstone>/include'.
libxdc = cc.find_library('xdc', has_headers: ['libxdc.h'], static: true, required: false)
nyx_capstone = cc.find_library('capstone', static: true, required: false)

if libxdc.found() and nyx_capstone.found()
  i386_ss.add(when: 'CONFIG_NYX', if_true: [files(
    'nyx.c',
    'nyx-snapshot.c',
    'nyx-pt.c',
  ), libxdc, nyx_capstone])
endif
