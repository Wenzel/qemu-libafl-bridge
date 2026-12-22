# libxdc and the capstone it links against are not packaged. Configure and every
# later ninja run need LIBRARY_PATH=<libxdc>:<capstone> in the environment, and
# configure needs --extra-cflags='-I<libxdc> -I<capstone>/include'. With
# --enable-nyx a build that cannot find them fails instead of dropping the device.
libxdc = cc.find_library('xdc', has_headers: ['libxdc.h'], static: true,
                         required: get_option('nyx'))
nyx_capstone = cc.find_library('capstone', static: true,
                               required: get_option('nyx'))

if libxdc.found() and nyx_capstone.found()
  i386_ss.add(when: 'CONFIG_NYX', if_true: [files(
    'nyx.c',
    'nyx-snapshot.c',
    'nyx-pt.c',
  ), libxdc, nyx_capstone])
endif
