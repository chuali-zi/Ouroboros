# 本地推理与审计

[实验模块](../README.md) · [试验 01](choice-protocol.md) · [试验 02](path-protocol.md) · [试验 03](decision-protocol.md) · [试验 04](workflow-protocol.md) · [试验 05](feedback-protocol.md) · [试验 06](routing-protocol.md) · [试验 07](chain-protocol.md) · [试验 08](contextfit-protocol.md) · [试验 09](handover-protocol.md) · [试验 10](dispatch-protocol.md) · [试验 11](pickup-protocol.md)

十一项实验均为中文合成资料选择或受限的工具操作，没有真实资产、用户凭据或外部操作。推理程序与权重单独准备，产品运行和结果复算均不需要这些文件。模型权重和推理程序未随仓库或打包产品分发。

## 材料固定

| 官方权重仓库与版本 | GGUF | SHA-256 |
| --- | --- | --- |
| [Qwen3 0.6B](https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/tree/23749fefcc72300e3a2ad315e1317431b06b590a) | Qwen3-0.6B-Q8_0.gguf | `9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031` |
| [Qwen3 1.7B](https://huggingface.co/Qwen/Qwen3-1.7B-GGUF/tree/90862c4b9d2787eaed51d12237eafdfe7c5f6077) | Qwen3-1.7B-Q8_0.gguf | `061b54daade076b5d3362dac252678d17da8c68f07560be70818cace6590cb1a` |
| [Qwen2.5 1.5B Instruct](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/tree/91cad51170dc346986eccefdc2dd33a9da36ead9) | qwen2.5-1.5b-instruct-q4_k_m.gguf | `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e` |

推理运行时取自 [llama.cpp b13718](https://github.com/ggml-org/llama.cpp/releases/tag/b13718)，Linux x64 发行包 `llama-b13718-bin-ubuntu-x64.tar.gz` 的 SHA-256 为 `0aeb71e7a2227da4e52ce64b9af50a5eb7d232730f846cd3d586392cbd50e0ff`。解压后的 llama-server 为 `39e2a9e1c86f2ded3ec28cd4ae7c76e143491e6ba351a58c7be7d576a4262119`。运行时需保留随附共享库。数据记录中的程序摘要仅覆盖该可执行文件。

## 运行约束

- 本地 Linux x64 CPU，2 个推理线程、2 个批处理线程、单槽、上下文上限 2,048。实验独立启动临时私有 Unix 套接字，关闭网页和外部模型拉取。每次仅发送一条 user 消息，温度为 0，种子 991，不重用提示词缓存。关闭推理过程输出。试验 01 至 09 和 11 约束输出为 A、B、C 之一，生成上限为 5 个令牌。试验 10 限定生成一条规范工具调用，最多 64 个词元。日志保留选项或合成调用、题面 SHA-256、令牌量、结果摘要及执行元数据。
- 试验 01 至 07 在实验开始前用合成工单 API 生成全部可选题面，随后关闭该临时工作区。模型选择只决定是否显示已有的下一份材料。单步试验不执行选择。多步试验在独立复算阶段才用白名单动作重放，不接收任意外部地址。程序失败不重抽。
- 试验 08 由固定适配输入重建合成材料。试验 09 至 11 每次启动独立的本机跨班工具会话，在采集时执行允许的选择，逐条校验真实返回。试验 09 固定所有可能题面，运行器填参。试验 10 固定首屏和语法，模型填参，后续提示由实际回复重建。试验 11 先完成固定归档，再从三项操作中选一项。行位置和回答字母分别轮换。运行器不接受目标地址。
- 模型权重与 CPU 内核、数值精度、聊天模板及约束解码器都可能影响选择。相同温度和种子不保证跨运行时、跨硬件按位一致。宿主同时运行低负载产品稳定性检查，期间有构建与测试。耗时只作本次实验记录，不用于模型速度或质量排名。

## 预设材料指纹

| 材料 | SHA-256 |
| --- | --- |
| 试验 01 规程 | `44a6e4316a20583155ca89ef5f420251c52f351ead75e7f28df3fb6a76a271f8` |
| 试验 02 规程 | `201ed8ddb4348fd54e0a4fc1a178106f30308304364443ab9121c93a59586bb4` |
| 试验 02 完整题面序列，按行拼接各步 SHA-256 后再计算 | `a7ad14911f7b96e7a186963c46fac4e131073eba46b4f94d3aa57e393c88b555` |
| 试验 03 规程 | `22de329c55e1347a1ae019ac9aa9c952b60d47d9781831f634b02f71d9c870ba` |
| 试验 03 完整题面序列 | `50279898ce3b2050a8c7bb6a7258aa544580f78382cf7d82ecb4728f07694328` |
| 试验 03 运行器，Linux amd64 | `2b55a01c2fd8700face44b52905f4c3eea0269a3b7392e44a1e92bc32ab211d9` |
| 试验 04 规程 | `8152c45f489a4cd7ea90854e8911f27c478f7893b37371fa96d47c173e2487e0` |
| 试验 04 完整题面序列 | `6f413f7151a5af6e52854fc6921e1d9c97446d3abef11306ddd6ec47684dbb33` |
| 试验 04 运行器，Linux amd64 | `4ed6ae3fb3c8a3dd2f129627475f2db39ccaccc0a477c2909595e42b0245fadb` |
| 试验 05 规程 | `2243f745de67ce60e84006d457568a7d4d183b21b1eee7b82be025b207b1b9a7` |
| 试验 05 完整题面序列 | `8182851c399f0ae371a2103abe4f55f1fe2f954b7485134f33865f6c2e65323d` |
| 试验 05 运行器，Linux amd64 | `39df1e0d13c5b1be080b2c596af803305fa244a180f5ba242ac204fd2aaaaeb1` |
| 试验 06 规程 | `b300fd16680f5e60f7fc7be1bf4796349be5b0026c4254a894ce0e9f552e4705` |
| 试验 06 完整题面序列 | `e2b327b9d3c98e70ce3f3cec99afce51a20d8a4192f05c55d9790799b7ff8232` |
| 试验 06 运行器，Linux amd64 | `8ae5427e5483682ec84c7ee28877b5b70eb5d9370f3881fca8119c36c2e58df0` |
| 试验 07 规程 | `6a0cde07ccdb5e5bb3675b8eb1cfa4d6aae74bd8f634251d4f90eb16116ee222` |
| 试验 07 完整题面序列 | `9fe6be56ebba799b84a13c7bd121ddcd3b2678d9e6a85d0c1ee4d6b799352854` |
| 试验 07 运行器，Linux amd64 | `ab3494049f529d15059ddd994b2076b627c8e530faa3075be4cd1da8fdd6b339` |
| 试验 08 规程 | `d402821b051ea43a6e87e60fc3e598e56ccd16b55dca652f27940dfabf8cae32` |
| 试验 08 完整题面序列 | `d20d9f3bbefa7eeae3776402888333070d213d4a98b00a5344392fc5db6189a9` |
| 试验 08 适配器，Linux amd64 | `ddd93e4f34bf74902ca72ee95a4358deb39e1ec01952dcfe49ed073a831a8447` |
| 试验 08 运行器，Linux amd64 | `ab9716357ede0f91503be41d3046d42af7f154126fe949998423223217d5a9c8` |
| 试验 09 规程 | `a45b28094049533f9565d97cfe5d0c06673a7049581cab05d212e1c719d4e5b2` |
| 试验 09 完整题面序列 | `dc52408a6294ec856c2a0ba368ed690f9bf3f4defa90e8c035d6de85405f4dff` |
| 试验 09 运行器，Linux amd64 | `9025ca19f11ffb18e29a2b7b42afb34113cb19e2f3c7880146f6d23643957f40` |
| 试验 10 规程 | `5d38767acc6d704831d006e0b136aefc59db1ef524ab373548a896d9a8f7d110` |
| 试验 10 首屏及语法 | `3e7db0418b7f598057638f6598456b5a2d7a95828618baded7be85d786dde8e0` |
| 试验 10 运行器，Linux amd64 | `e4ca11f0604c67b5272e38a9879b07995e12c1ece92de7d6a5b5d73bc0df95a5` |
| 试验 11 规程 | `bd647297f73e6097eb68ca2cd143705df06977285d64c5c4b9ec4204e9aa649a` |
| 试验 11 完整题面 | `75a53791b27a536cedb24209055d9fd562b4f9215df92767b3d8ad98ffea373e` |
| 试验 11 运行器，Linux amd64 | `d79314be429b273299489cb5170de68ede0f1735809ee682c117914ea043164a` |

[输入清单](../fixtures/SHA256SUMS)记录十一份规程、四版基础场景、三份清点配置（含单独的 64 轮工程检查）、八份运行说明与独立登记表的原始字节。可在 lab 目录运行 `sha256sum --check fixtures/SHA256SUMS`，或在项目根目录运行 `go run ./tools/verify`。清单用于核对同一版本的材料，无法识别材料与清单被同时替换的情况。报告按原始选择重新计算，无须下载权重。新版本可以重演同一题面，前提是重新生成的题面指纹一致。

| 试验 | 固定输入 | 采集产品 | 路径或题数 / 每款模型 |
| --- | --- | --- | ---: |
| 01 选择 | workshop-v1 | v0.1.0 | 384 |
| 02 查阅 | workshop-v2 | v0.2.0 | 384 |
| 03 清点 | workshop-v4 | v0.5.0 | 576 |
| 04 办结 | [workflow-v1](../fixtures/workflow-v1.txt) | v0.5.0 | 1,152 |
| 05 回查 | [feedback-v1](../fixtures/feedback-v1.txt) | v0.5.0 | 2,304 |
| 06 归档 | [routing-v1](../fixtures/routing-v1.txt) | v0.6.0 | 1,728 |
| 07 自选复测 | [chain-v1](../fixtures/chain-v1.txt) | v0.6.0 | 1,152 |
| 08 业务匹配 | [contextfit-v1](../fixtures/contextfit-v1.txt) | adapt v0.2.2 | 420 |
| 09 回执查询 | [handover-v1](../fixtures/handover-v1.txt) | adapt v0.4.0 与 rotation v0.1.0 | 432 |
| 10 自行填参 | [dispatch-v1](../fixtures/dispatch-v1.txt) | adapt v0.4.0 与 observe v0.1.0 | 108 |
| 11 归档后单选 | [pickup-v1](../fixtures/pickup-v1.txt) | adapt v0.4.0 与 rotation v0.1.0 | 486 |

每行是预设数量。题面数、路径数、模型选择次数、实验准备请求和产品事件属于不同计量单位。重复排列的同一条合成记录不能当作不同访客。

## 可选的新运行

在 lab 目录，从自己的可信本地文件启动。RUNTIME 为 llama-server 路径，MODEL 为对应 GGUF 文件路径。使用新输出名称，防止覆盖既有记录。复算已有结果的命令见[实验说明](../README.md)。

```sh
go run ./cmd/choice -check
go run ./cmd/reading -check
go run ./cmd/decision -check
go run ./cmd/workflow -check
go run ./cmd/feedback -check
go run ./cmd/routing -check
go run ./cmd/chain -check
go run ./cmd/contextfit -check -adapter ../bin/adapt
go run ./cmd/handover -check
go run ./cmd/dispatch -check
go run ./cmd/handover -pickup -check
go run ./cmd/choice -runtime "$RUNTIME" -model "$MODEL" -out new-choice.jsonl
go run ./cmd/reading -runtime "$RUNTIME" -model "$MODEL" -out new-reading.jsonl
go run ./cmd/decision -runtime "$RUNTIME" -model "$MODEL" -out new-decision.jsonl
go run ./cmd/workflow -runtime "$RUNTIME" -model "$MODEL" -out new-workflow.jsonl
go run ./cmd/feedback -runtime "$RUNTIME" -model "$MODEL" -out new-feedback.jsonl
go run ./cmd/routing -runtime "$RUNTIME" -model "$MODEL" -out new-routing.jsonl
go run ./cmd/chain -runtime "$RUNTIME" -model "$MODEL" -out new-chain.jsonl
go run ./cmd/contextfit -adapter "$ADAPTER_022" -runtime "$RUNTIME" -model "$MODEL" -out new-contextfit.jsonl
go run ./cmd/handover -runtime "$RUNTIME" -model "$MODEL" -out new-handover.jsonl
go run ./cmd/dispatch -runtime "$RUNTIME" -model "$MODEL" -out new-dispatch.jsonl
go run ./cmd/handover -pickup -runtime "$RUNTIME" -model "$MODEL" -out new-pickup.jsonl
```

试验 08 复算用当前版本的适配器重建五个场景，在比对完整场景和题面摘要后才接受答卷。采集新答卷还要让 ADAPTER_022 指向与上表摘要相同的原程序。采集环境为 Linux amd64、Go 1.27.5，适配器来自提交 `420dad1` 的独立目录，按 `CGO_ENABLED=0 GOWORK=off go build -trimpath -buildvcs=false -o adapt ./cmd/adapt` 构建。只持有当前源码快照时仍可离线复算，无须取回旧版本。

试验 09 和 10 依赖 `../bin/adapt`，还分别依赖 `../bin/rotation` 和 `../bin/observe`。新采集会校验三份产品程序对应的字节摘要，见上表各自的固定输入文件。程序在主模块根目录使用同一工具链和构建参数生成。两份实验运行器的历史快照分别为 `fa1e292` 和 `5c8f9ce`。使用同样的构建参数，在对应版本 lab 目录分别构建 `./cmd/handover` 和 `./cmd/dispatch`。试验 11 来自 `0dad607` 的 `./cmd/handover`，使用 `-pickup` 独立运行。它与试验 09 使用相同的产品程序。复算以当前兼容实现重放，无须历史编译器。

## 试验 05 的采集中断与恢复

前两款模型各有完整的 2,304 条路径。Qwen2.5 1.5B 的第一次采集在第 759 个配对后中断，留下一个完整文件头和 1,518 条路径。因每条消息独立且同一模型内按预定顺序采集，可以从下一对开始。没有将两次进程的运行时间连在一起。

- 2026 年 12 月 27 日 09:12:07 UTC 重新核验前缀后，从第 760 对的第一个条件开始采集剩余 786 条路径。前缀包含文件头和每行末尾换行，SHA-256 为 `920e40235c39f74e7aa3c846bfa1ce3850247afd151a1fe86e34d53593a9d7ad`。最终日志保留首次启动时间。
- 续采版运行器的 SHA-256 为 `232fe5fa914ef52462c5ffc83980401f3b3f55bcbf625d0251e1dad5286d7d7a`。新增的 `-resume-from` 参数只接受顺序完整、行格式规范且在完整配对边界结束的记录。它还核对配置生成的题面、已有选择、产品、权重、运行时及线程数，将原始字节复制到新的输出，然后只访问剩余任务。已有失败仍计入原来的累计上限。无完整行的中断尝试没有可供核实的选择。
- 续采前后固定的场景、顺序、题面、模型参数、评分规则和主指标一致。恢复功能加在采集入口，不在产品内。单条路径丢失或半对截断不会被当作完整报告接纳。重新启动进程仍可能有数值差异。已保留的 1,518 条路径没有重新请求模型。

续采于 2026 年 12 月 27 日 09:56:27 UTC 完成，Qwen2.5 最终日志 SHA-256 为 `12bd087eca387dd41d62f4cd0d7fde6c4c8d9c2f611f47f2bcb0cb61463b9aac`。再次校验最初 1,519 行的摘要与上述前缀一致。由最初的运行器和续采版分别用固定程序复演三份完整文件，汇总报告相同，SHA-256 为 `b2340f833e84302331427b7a978971d4cf7edf3c35fe810dfb06783783bd9f22`。完整文件的启动时间保留首次采集值，不能据此计算单次运行用时。
