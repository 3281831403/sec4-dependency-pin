依赖声明里写着大约等于某版本，实际装上来的是另一个大版本，构建结果每次都不同：依赖必须钉到精确版本；钉版必须带摘要；升级必须显式变更并留痕；不得出现范围声明；摘要必须与登记一致；批量校验各项目独立。不变量是同一份声明永远解析出同一版本，范围声明一律不通过。

## 数据约定

清单使用普通映射表示。顶层字段为 name 与 dependencies。dependencies 是条目序列，每个条目至少包含 name、spec 与 hash；hash 采用算法名加冒号再加摘要的形式。upgrade 字段用于记录一次显式升级。

注册表按包名和版本保存记录，记录包含 digest 与 algorithm。digest 同样采用算法名加冒号再加摘要的形式。

## 接口

parse_manifest 返回 project、dependencies、duplicates 与 upgrades。dependencies 以包名为键，重复声明记录在 duplicates 中，并保留先出现的声明。

check_exact 仅接受双等号加数字版本的写法。

check_range 对精确钉版返回 true，对任何范围写法返回 false，即使调用方在策略里表示宽松也不放行。

check_digest 要求摘要存在，并且算法与摘要值都与注册表登记完全一致。

check_upgrade 接受同版本，或带有完整升级记录的新版本；降级只有在策略明确允许时才可接受，并且仍然需要升级记录。

resolve 只读取钉版，不重新选择版本，也不接受范围声明。

validate_manifest 返回问题列表，每项形如类别加冒号再加包名，覆盖范围声明、缺少摘要与重复条目。

pin_batch 逐个处理项目，单个项目的失败不影响其他项目，项目之间不共享解析结果。

## 运行

python -m pytest tests -q

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

