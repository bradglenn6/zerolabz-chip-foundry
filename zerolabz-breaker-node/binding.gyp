{
  "targets": [
    {
      "target_name": "zlb_breaker_napi",
      "sources": [
        "src/breaker_napi.cpp"
      ],
      "include_dirs": [
        "../zerolabz-ai-breaker-chip/include"
      ],
      "cflags_cc": [
        "-std=c++20",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror"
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
        ]
      ]
    }
  ]
}
