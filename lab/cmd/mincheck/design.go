package main

import "fmt"

// These expected labels are hand-specified. They are not read from the CLI.
type marks uint8

const (
	people marks = 1 << iota
	contact
	notes
	all = people | contact | notes
)

func (m marks) String() string {
	return [...]string{"none", "people", "contact", "people+contact", "notes", "people+notes", "contact+notes", "people+contact+notes"}[m]
}

var groups = []struct {
	class marks
	names []string
}{
	{people, []string{"姓名", "员工姓名", "值班员工", "值班人员", "联系人", "经办人", "操作人", "负责人", "审核人"}},
	{contact, []string{"电话", "联系电话", "手机", "手机号", "手机号码", "邮箱", "电子邮箱"}},
	{notes, []string{"备注", "工单备注", "内部备注"}},
}

func labels() []string {
	var result []string
	for _, g := range groups {
		result = append(result, g.names...)
	}
	return result
}

type source struct {
	kind                            string
	mapped, partition, timed, bom   bool
	missingShift, newKeys, ordinary bool
	base                            string
	variant                         int
	check                           string // expected sensitivity outcome, empty if off
}

type trial struct {
	id, title string
	form      source
	extra     []string
	position  int
	fault     string
	role      string
	reserved  string
	want      marks
	status    string
}

func (t trial) paired() bool { return t.status != "invalid" && t.status != "usage" }

func design() []trial {
	var out []trial
	counts := map[string]int{}
	add := func(section string, t trial) {
		counts[section]++
		t.id = fmt.Sprintf("%s%02d", section, counts[section])
		out = append(out, t)
	}
	fleet := source{kind: "haul"}
	for _, g := range groups {
		for _, h := range g.names {
			add("A", trial{title: "单列 " + h, form: fleet, extra: []string{h}, position: len(out) % 3, want: g.class, status: "initial"})
		}
	}
	dual := source{kind: "dual", partition: true, bom: true, check: "stable"}
	old := dual
	old.mapped, old.base = true, "B01"
	thin := old
	thin.kind, thin.check = "thin", "changed"
	ward := source{kind: "medical", timed: true, mapped: true, check: "stable"}
	missing := ward
	missing.missingShift, missing.base, missing.check = true, "B03", "deferred"
	changed := ward
	changed.variant, changed.base = 3, "B03"
	switchDomain := source{kind: "factory", base: "B01"}
	for _, t := range []trial{
		{title: "全部十九列，分区同号、列换序、BOM 和 CRLF", form: dual, extra: labels(), position: 3, want: all, status: "initial"},
		{title: "仓储标准表，无多余列", form: source{kind: "stock"}, status: "initial"},
		{title: "设备后勤，空列、码表与跨日时间", form: ward, extra: []string{"审核人", "电子邮箱"}, fault: "empty", want: people | contact, status: "initial"},
		{title: "制造，备注单元格恰好 16 KiB", form: source{kind: "factory"}, extra: []string{"工单备注"}, position: 2, fault: "cell", want: notes, status: "initial"},
		{title: "分区重号、映射、旧批和稳定性检查", form: old, extra: []string{"值班员工", "手机号", "内部备注"}, position: 3, want: all, status: "same"},
		{title: "同一旧批，排水只剩三张", form: thin, extra: []string{"联系人", "工单备注"}, position: 3, want: people | notes, status: "review"},
		{title: "设备后勤，原有班次缺失", form: missing, extra: []string{"手机", "备注"}, position: 1, want: contact | notes, status: "review"},
		{title: "设备后勤，换变体并检查旧批", form: changed, extra: []string{"操作人"}, want: people, status: "variant"},
		{title: "制造与矿业旧批不兼容", form: switchDomain, extra: []string{"邮箱", "负责人", "备注"}, want: all, status: "review"},
		{title: "只换工单与分区标识及附带列", form: source{kind: "dual", partition: true, newKeys: true, base: "B01"}, extra: []string{"员工姓名", "电话"}, position: 2, want: people | contact, status: "same"},
		{title: "映射未附加个人列，继承旧批", form: old, status: "same"},
		{title: "制造，含备注的 CSV 恰好 1 MiB", form: source{kind: "payload"}, extra: []string{"备注"}, position: 2, fault: "file", want: notes, status: "initial"},
		{title: "仓储，恰好 4096 条数据", form: source{kind: "rows"}, extra: []string{"电话"}, position: 1, want: contact, status: "initial"},
		{title: "矿业的备注引用其他行业闭单片段", form: old, extra: []string{"备注"}, position: 2, fault: "other-domain", want: notes, status: "same"},
	} {
		add("B", t)
	}

	add("C", trial{title: "普通入口不能启用精简", form: source{kind: "haul", ordinary: true}, status: "usage"})
	for _, extra := range []string{
		"额外字段", "来源站点", "站点", "所属站点", "来源站点编号", "source site id", "地址", "家庭住址", "工号", "站点号", "客户地址",
		"姓 名", " 电话", "电话 ", "联-系-人", "手_机_号", "内.部.备.注", "ＮａＭｅ", "email",
	} {
		add("C", trial{title: fmt.Sprintf("额外列「%s」", extra), form: fleet, extra: []string{"备注", extra}, status: "invalid"})
	}
	add("C", trial{title: "同名的可移除列", form: fleet, extra: []string{"联系电话", "联系电话"}, status: "invalid"})
	add("C", trial{title: "重复的必需列", form: fleet, extra: []string{"备注", "工单号"}, status: "invalid"})
	add("C", trial{title: "有映射仍存在未声明的来源列", form: old, extra: []string{"审核人", "额外字段"}, status: "invalid"})

	for _, f := range []struct {
		name, title string
		form        source
	}{
		{"key", "工单号为缺值标记", fleet},
		{"space", "工单号夹空白", fleet},
		{"part", "重号工单漏填分区", dual},
		{"placeholder", "分区为缺值标记", old},
		{"unknown", "码表未收录的环节", old},
		{"tie", "同一工单并列时刻", ward},
		{"open", "工单未闭合", fleet},
		{"short", "末行缺少可移除列的单元格", fleet},
		{"quote", "备注中的引号未闭合", fleet},
		{"utf8", "备注不是 UTF-8", fleet},
		{"cell+", "备注单元格 16 KiB 多一字节", source{kind: "factory"}},
		{"file+", "整表 1 MiB 多一字节", source{kind: "payload"}},
		{"rows+", "4097 条完整事件", source{kind: "rows"}},
	} {
		add("D", trial{title: f.title, form: f.form, extra: []string{"备注"}, position: 2, fault: f.name, status: "invalid"})
	}

	add("D", trial{title: "两线同号却无分区，联系人不能充当分区", form: source{kind: "dual"}, extra: []string{"联系人"}, fault: "unscoped", status: "invalid"})
	add("D", trial{title: "保留的行业列实际冲突", form: fleet, extra: []string{"备注"}, fault: "mixed", status: "invalid"})

	// A role must be rejected even when the actual cell values are valid.
	// Use a single reserved header in each otherwise well-formed codebook.
	reserved := append(labels(),
		"详细地址", "联系地址", "家庭住址", "地址", "工号", "员工编号", "姓名拼音", "邮箱地址",
		"name", "employee name", "email", "phone", "mobile", "notes", "contact", "comment",
		"来源站点", "站点", "所属站点", "来源站点编号", "source site id", "站点号", "客户地址",
		"姓 名", "联-系-人", "手_机_号", "内.部.备.注", "E.MaIl", "Ｅｍｐｌｏｙｅｅ＿ＮＡＭＥ", "SOURCE-Site_ID",
	)
	roles := []string{"工单号", "工单分区", "行业", "设备类型", "环节", "事件序号", "附件数", "班次"}
	for i, name := range reserved {
		role := roles[i%len(roles)]
		add("E", trial{title: "「" + name + "」指定为" + role, form: old, role: role, reserved: name, status: "invalid"})
	}
	return out
}
