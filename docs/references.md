# 参考项目与设计取舍

截至 2026 年 12 月 26 日，以下项目已在开发工作区独立检出或下载固定发行归档。第三方原始文件未装入产品、源码压缩包或二进制试用包。未运行这些参考项目。许可一列仅作定位，具体适用范围以对应提交中的文件为准。

| 参考与版本 | 关注的问题 | 在本项目中的决定 |
| --- | --- | --- |
| [chuali-zi/multi-agent · 153231e](https://github.com/chuali-zi/multi-agent/tree/153231e79f771cc1d19eb57b455096f6f9f91efc) | 同一任务前缀分叉、配对评估、去除多余路径 | 复用实验设计思路，单独验证任务是否正确结束。实验与服务各有独立的 Go 模块 |
| [artex-maze · fdf80cb](https://github.com/yire19/artex-maze/tree/fdf80cba58505c87df78212f37c1fa97a4e5c0f4) · MIT | 同种子重建 | 编号直接派生字段，重访可核对，减少常驻内容 |
| [Mazetrix · bc00c9b](https://github.com/misecx/mazetrix/tree/bc00c9b6ffbc08fe4aab96c237412bf658e45d51) · AGPL-3.0 | 重访稳定性、不同路径的去重 | 分开统计编号、两联关系、去掉编号与站次的业务组合 |
| [Chicane · 30631d5](https://github.com/manifold-security/chicane/tree/30631d5d9a000f22b94e4a9722be7929da0d309e) · Apache-2.0 | 模拟写入、幂等和跨请求读回 | 同一会话先渲染与核对预算，再发布，复用历史回执 |
| [AgentTarpit · 1f103be](https://github.com/Tenrion618/agent-tarpit/tree/1f103be5896505d8c7e063b6b3c719f78474838d) · MIT | 后继生成及步数上限 | 区分自愿结束、到达上限和自动化脚本固定步数 |
| [Haldir · c87fc57](https://github.com/egeominotti/haldir/tree/c87fc575c0cb86c6954fcdef0a4f94af092d2f53ef9752516a7f266bab682f00) · Apache-2.0 | 同一资源的多种呈现 | 访客 HTML 和 JSON 共享同一份业务视图与版本 |
| [Sahara · d2c0125](https://github.com/Coff0xc/sahara/tree/d2c0125922f24058d77c820605dd8c4d1a33172d) · AGPL-3.0 | 有界场景、工单与依赖 | 保留合成业务语义，下一张复测单由上一笔已登记的决定产生 |
| [Nepenthes · 2.8](https://zadzmo.org/downloads/nepenthes/file/nepenthes-2.8.tar.gz) · MIT，附第三方声明 | 按需展开与低成本响应 | 只由主动读取触发展示，使用明确的终止条件和资源上限 |

Nepenthes 原始发行包 SHA-256 为 `67b990fa8f6ca647355c63fabcb1b3916e72d1eb208250c4aed3626d4d361b8f`。提取时仅保留普通文件和目录，跳过归档内的符号链接。

## 使用边界

- 产品实现从零编写。正式公开前仍需作者选定发布许可证并审查声明。
- [文献和仓库证据](../research/docs/evidence.md)记录完整出处与版本。[开源对照](../research/docs/comparison.md)区分作者宣称、实现可见事实和仍缺的证据。
- [行为试验](../lab/README.md)只使用合成内容与本地模型。参考项目中的指标与本项目的实测结果不能直接合并。
