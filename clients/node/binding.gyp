{
  "targets": [
    {
      "target_name": "zerolabz_chip_ipc",
      "sources": [
        "native/chip_ipc_napi.cc"
      ],
      "include_dirs": [
        "native/include"
      ],
      "cflags_cc": [
        "-std=c++20",
        "-O3",
        "-Wall",
        "-Wextra"
      ],
      "conditions": [
        [
          "OS=='linux'",
          {
            "libraries": [
              "-lrt",
              "-lpthread"
            ]
          }
        ],
        [
          "OS=='win'",
          {
            "msvs_settings": {
              "VCCLCompilerTool": {
                "AdditionalOptions": [
                  "/std:c++20"
                ]
              }
            }
          }
        ]
      ]
    }
  ]
}
