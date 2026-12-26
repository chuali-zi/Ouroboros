# 本地推理与审计

[实验模块](../README.md) · [试验 01](choice-protocol.md) · [试验 02](path-protocol.md) · [试验 03](decision-protocol.md)

三项实验均为中文合成资料选择，没有真实资产、用户凭据或外部操作。推理程序与权重单独准备，产品运行和结果复算均不需要这些文件。模型权重和推理程序未随仓库或打包产品分发。

## 材料固定

| 官方权重仓库与版本 | GGUF | SHA-256 |
| --- | --- | --- |
| [Qwen3 0.6B](https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/tree/23749fefcc72300e3a2ad315e1317431b06b590a) | Qwen3-0.6B-Q8_0.gguf | `9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031` |
| [Qwen3 1.7B](https://huggingface.co/Qwen/Qwen3-1.7B-GGUF/tree/90862c4b9d2787eaed51d12237eafdfe7c5f6077) | Qwen3-1.7B-Q8_0.gguf | `061b54daade076b5d3362dac252678d17da8c68f07560be70818cace6590cb1a` |
| [Qwen2.5 1.5B Instruct](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/tree/91cad51170dc346986eccefdc2dd33a9da36ead9) | qwen2.5-1.5b-instruct-q4_k_m.gguf | `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e` |

推理运行时取自 [llama.cpp b13718](https://github.com/ggml-org/llama.cpp/releases/tag/b13718)，Linux x64 发行包 `llama-b13718-bin-ubuntu-x64.tar.gz` 的 SHA-256 为 `0aeb71e7a2227da4e52ce64b9af50a5eb7d232730f846cd3d586392cbd50e0ff`。解压后的 llama-server 为 `39e2a9e1c86f2ded3ec28cd4ae7c76e143491e6ba351a58c7be7d576a4262119`。运行时需保留随附共享库。数据记录中的程序摘要仅覆盖该可执行文件。

## 运行约束

- 本地 Linux x64 CPU，2 个推理线程、2 个批处理线程、单槽、上下文上限 2,048。实验独立启动临时私有 Unix 套接字，关闭网页和外部模型拉取。每次仅发送一条 user 消息，温度为 0，种子 991，不重用提示词缓存。关闭推理过程输出，约束输出为 A、B、C 之一，生成上限为 5 个令牌。日志只记录选项、题面 SHA-256、令牌量与执行元数据。
- 实验开始前用合成工单 API 生成全部可选题面，随后关闭该临时工作区。模型选择只决定是否显示已有的下一份材料。单步试验不执行选择。多步试验在独立复算阶段才用白名单动作重放，不接收任意外部地址。程序失败不重抽。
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

## 可选的新运行

在 lab 目录，从自己的可信本地文件启动。RUNTIME 为 llama-server 路径，MODEL 为对应 GGUF 文件路径。使用新输出名称，防止覆盖既有记录。复算已有结果的命令见[实验说明](../README.md)。

```sh
go run ./cmd/choice -check
go run ./cmd/reading -check
go run ./cmd/decision -check
go run ./cmd/choice -runtime "$RUNTIME" -model "$MODEL" -out new-choice.jsonl
go run ./cmd/reading -runtime "$RUNTIME" -model "$MODEL" -out new-reading.jsonl
go run ./cmd/decision -runtime "$RUNTIME" -model "$MODEL" -out new-decision.jsonl
```
