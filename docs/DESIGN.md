# sigcover — 设计说明

## 判定边界

- A signature record and an asset flag are both accepted as proof of signing, so either pipeline style works.
- Coverage is computed from the same asset set that produced the individual findings, avoiding a second source of truth.
- Orphan signatures are reported because they usually mean a renamed or deleted artifact was never re-signed.

## 证据模型

每条 Finding 固定字段：source、line、rule、title、severity、why、evidence。
evidence 是原始输入行的截断副本（≤200 字符），保证结论可回到输入复核。

## 一致性契约

render_text 与 render_json 只消费同一个 Report 对象；规则选择、排序、严重度过滤
全部在 audit 阶段完成。格式化函数禁止二次筛选。

## 静默可见

零 finding 时必须写一条 note。输入解析失败写 errors。
