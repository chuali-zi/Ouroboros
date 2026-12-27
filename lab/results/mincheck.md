# 自动精简与手工选列对照

共 120 个固定条件，120 个符合预期。33 个成对条件中，30 个 ZIP 逐字节相同，3 个需要复核。

整套串行调用 251 次，包含 14 个不重复的手工对照。

| 组别 | 验证内容 | 条件 | 符合预期 |
| --- | --- | ---: | ---: |
| A | 逐项精确列名 | 19 | 19 |
| B | 四行业、码表、跨批、逐单检查和合法边界 | 14 | 14 |
| C | 普通入口、近似名、重复或额外字段 | 23 | 23 |
| D | 坏单、坏格式与超限 | 15 | 15 |
| E | 保留名称被指定为映射来源 | 49 | 49 |

| 条件 | 业务变化 | 精简命中 | 联合删单检查 | 决定 | 核验 |
| --- | --- | --- | --- | --- | --- |
| B01 | 全部十九列，分区同号、列换序、BOM 和 CRLF | people+contact+notes | stable | initial | 通过 |
| B02 | 仓储标准表，无多余列 | none | — | initial | 通过 |
| B03 | 设备后勤，空列、码表与跨日时间 | people+contact | stable | initial | 通过 |
| B04 | 制造，备注单元格恰好 16 KiB | notes | — | initial | 通过 |
| B05 | 分区重号、映射、旧批和稳定性检查 | people+contact+notes | stable | same | 通过 |
| B06 | 同一旧批，排水只剩三张 | people+notes | changed | review | 通过 |
| B07 | 设备后勤，原有班次缺失 | contact+notes | deferred | review | 通过 |
| B08 | 设备后勤，换变体并检查旧批 | people | stable | variant | 通过 |
| B09 | 制造与矿业旧批不兼容 | people+contact+notes | — | review | 通过 |
| B10 | 只换工单与分区标识及附带列 | people+contact | — | same | 通过 |
| B11 | 映射未附加个人列，继承旧批 | none | stable | same | 通过 |
| B12 | 制造，含备注的 CSV 恰好 1 MiB | notes | — | initial | 通过 |
| B13 | 仓储，恰好 4096 条数据 | contact | — | initial | 通过 |
| B14 | 矿业的备注引用其他行业闭单片段 | notes | stable | same | 通过 |

只对照固定合成输入。结果不能证明匿名性，也不能说明其他列中没有个人信息。
