"use client";

import * as React from "react";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import { cyberspaceSourceLabels } from "@/lib/cyberspace-source-labels";
import type {
  CyberspaceCandidateEvidence,
  CyberspaceDiscoveryRun,
  CyberspaceTaskCandidate,
  CyberspaceTaskCandidatePage,
} from "@/lib/types";

const ownership: Record<string, string> = {
  same_root_domain: "同根域",
  dns_a_record: "同根域直连 A/AAAA",
  dns_cname: "CNAME 解析链",
  dns_associated_ip: "DNS 关联地址",
  icp_match: "ICP备案匹配",
  certificate_subject_org_match: "证书持有者组织匹配",
  authorized_target_ip: "起始 IP 目标范围",
  human_confirmed_ownership: "已确认归属",
  task_egress_unverified: "网络出口发现，归属待核实",
};

const changeLabels = { sources: "搜索来源", ownership: "归属依据", service_hints: "被动服务线索" };
const priorities: Record<string, string> = { high: "高", medium: "中", low: "低" };
const relations: Record<string, string> = {
  subdomain: "子域名",
  icp: "ICP备案",
  certificate_subject_org: "证书组织",
  passive_service: "被动服务记录",
  shared_infrastructure: "CDN/WAF/共享入口地址",
  cdn_waf_or_shared_edge: "CDN/WAF/共享入口地址",
  direct_dns_address: "直连 A/AAAA 地址",
  cname_resolution: "CNAME 解析",
  cname_owned_address: "CNAME 终点归属已确认",
  dns_passive_service: "DNS 地址的被动服务记录",
  human_review: "复核记录",
  human_member_review: "复核记录",
};
const handlingStatuses: Record<string, string> = {
  pending: "自动处理中",
  auto_accepted: "已纳入测试",
  approved: "已纳入测试",
  rejected: "已排除",
};
const testStates: Record<string, string> = {
  not_scheduled: "尚未入队",
  queued: "等待测试",
  running: "测试中",
  paused: "测试已暂停",
  completed: "测试已完成",
  needs_review: "测试已结束，可跟进",
};

function listLabels(values: string[], labels: Record<string, string>): string {
  return values.map((value) => (Object.hasOwn(labels, value) ? labels[value] : value)).join("、") || "未记录";
}

function displayTime(value?: string): string {
  return value ? new Date(value).toLocaleString() : "未知";
}

function discoveryRunStateLabel(state: string): string {
  const labels: Record<string, string> = {
    completed: "完成",
    partial: "部分完成，可重新发现",
    failed: "失败",
    running: "执行中",
  };
  return labels[state] ?? "执行中";
}

function isActiveTest(item: CyberspaceTaskCandidate): boolean {
  return item.test_state === "queued" || item.test_state === "running" || item.test_state === "paused";
}

function isFinishedTest(item: CyberspaceTaskCandidate): boolean {
  return item.test_state === "completed" || item.test_state === "needs_review";
}

function EvidenceDetails({ evidence }: { evidence: CyberspaceCandidateEvidence }) {
  return (
    <dl className="space-y-1.5">
      <div>
        <dt className="inline font-medium">来源 </dt>
        <dd className="inline">{listLabels(evidence.sources, cyberspaceSourceLabels)}</dd>
      </div>
      <div>
        <dt className="inline font-medium">归属依据 </dt>
        <dd className="inline">{listLabels(evidence.ownership_evidence, ownership)}</dd>
      </div>
      {evidence.relation && (
        <div>
          <dt className="inline font-medium">来源关系 </dt>
          <dd className="inline">{listLabels(evidence.relation.split(","), relations)}</dd>
        </div>
      )}
      {evidence.icp && (
        <div>
          <dt className="inline font-medium">ICP备案 </dt>
          <dd className="inline">{evidence.icp}</dd>
        </div>
      )}
      <div>
        <dt className="font-medium">被动服务线索</dt>
        <dd>
          {evidence.service_hints?.length ? (
            <ul className="space-y-1">
              {evidence.service_hints.map((hint) => (
                <li key={JSON.stringify(hint)}>
                  {[
                    listLabels([hint.source], cyberspaceSourceLabels),
                    hint.host,
                    hint.connect_address && `连接地址 ${hint.connect_address}`,
                    hint.protocol,
                    hint.port,
                    hint.title,
                    hint.server,
                    hint.organization && `网络组织 ${hint.organization}`,
                    hint.asn && `ASN ${hint.asn}`,
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </li>
              ))}
            </ul>
          ) : (
            "未记录"
          )}
        </dd>
      </div>
      {!!evidence.related_addresses?.length && (
        <div>
          <dt className="inline font-medium">关联地址 / CNAME 目标 </dt>
          <dd className="inline font-mono">{evidence.related_addresses.join("、")}</dd>
          <p className="text-muted-foreground text-xs">记录 DNS、CNAME 与被动记录中的关联关系，供判断资产价值参考。</p>
        </div>
      )}
      {!!evidence.dns_evidence?.length && (
        <div>
          <dt className="font-medium">DNS 解析证据</dt>
          <dd>
            <ul className="space-y-1">
              {evidence.dns_evidence.map((record) => (
                <li key={`${record.domain}-${record.resolved_at ?? ""}`}>
                  <span className="font-mono">{record.domain}</span>
                  {record.cname_chain?.length ? ` → ${record.cname_chain.join(" → ")}` : " · 直连 A/AAAA"}
                  {record.addresses?.length ? ` · ${record.addresses.join("、")}` : ""}
                  {record.edge_signals?.length ? ` · 边缘识别：${record.edge_signals.join("、")}` : ""}
                  {record.resolved_at ? ` · ${displayTime(record.resolved_at)}` : ""}
                </li>
              ))}
            </ul>
          </dd>
        </div>
      )}
    </dl>
  );
}

function CandidateRow({ item }: { item: CyberspaceTaskCandidate }) {
  const changed = item.changed_fields ?? [];
  const needsAttention = changed.length > 0;
  const review = item.last_review;
  return (
    <li className="rounded-lg border">
      <details>
        <summary className="cursor-pointer rounded-lg px-3 py-2.5 text-sm focus-visible:outline-ring">
          <span className="break-all font-medium">{item.domain}</span>{" "}
          <Badge variant={needsAttention ? "secondary" : "outline"}>
            {needsAttention ? "证据有更新" : (handlingStatuses[item.handling_status] ?? item.handling_status)}
          </Badge>
          <span className="block break-words pl-4 text-muted-foreground text-xs">
            {listLabels(item.evidence.sources, cyberspaceSourceLabels)} · {listLabels(item.evidence.ownership_evidence, ownership)}
          </span>
        </summary>
        <div className="space-y-3 break-words border-t p-3 text-sm">
          <div className="text-muted-foreground text-xs">
            <p>ARTEX 最近获取时间 {displayTime(item.collected_at)}</p>
            <p>
              处理状态：{handlingStatuses[item.handling_status] ?? item.handling_status} · 测试状态：
              {testStates[item.test_state] ?? item.test_state}
            </p>
            {item.test_reason && <p>状态说明：{item.test_reason}</p>}
            <p>关联发现数：{item.finding_count}</p>
            {!!item.finding_summaries?.length && (
              <ul className="list-disc space-y-1 pl-5 text-foreground">
                {item.finding_summaries.map((summary) => (
                  <li key={summary}>{summary}</li>
                ))}
              </ul>
            )}
            {item.handling_reason && <p>处理说明：{item.handling_reason}</p>}
          </div>
          <EvidenceDetails evidence={item.evidence} />
          {review && (
            <section className="space-y-2 border-t pt-3">
              <h4 className="font-medium">{needsAttention ? "上次结论" : "评估结论"}</h4>
              <p className="text-muted-foreground text-xs">
                {listLabels([review.priority], priorities)}优先级 · 保存时间 {displayTime(review.recorded_at)}
              </p>
              <p className="whitespace-pre-wrap">{review.assessment}</p>
              {needsAttention && (
                <>
                  <p className="text-muted-foreground text-xs">
                    有变化的证据：{changed.map((field) => changeLabels[field]).join("、")}
                  </p>
                  <details>
                    <summary className="cursor-pointer font-medium">上次评估保存时的证据</summary>
                    <div className="pt-2">
                      <EvidenceDetails evidence={review.evidence} />
                    </div>
                  </details>
                </>
              )}
            </section>
          )}
        </div>
      </details>
    </li>
  );
}

export function CyberspaceCandidates({ taskId, onClose }: { taskId: string; onClose: () => void }) {
  const [request, setRequest] = React.useState({ offset: 0 });
  const [page, setPage] = React.useState<CyberspaceTaskCandidatePage | null>(null);
  const [runs, setRuns] = React.useState<CyberspaceDiscoveryRun[]>([]);
  const [discoveryRefresh, setDiscoveryRefresh] = React.useState(0);
  const [filter, setFilter] = React.useState<"all" | "active" | "done">("all");
  const [retryingDiscovery, setRetryingDiscovery] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  const { offset } = request;

  React.useEffect(() => {
    let active = true;
    api.taskCyberspaceCandidates(taskId, request.offset).then(
      (result) => {
        if (active) setPage(result);
      },
      () => {
        if (active) setFailed(true);
      },
    );
    return () => {
      active = false;
    };
  }, [taskId, request]);

  React.useEffect(() => {
    let active = true;
    api.taskCyberspaceDiscoveryRuns(taskId, discoveryRefresh).then(
      (result) => {
        if (active) setRuns(result.items ?? []);
      },
      () => {
        if (active) setRuns([]);
      },
    );
    return () => {
      active = false;
    };
  }, [taskId, discoveryRefresh]);

  function load(nextOffset: number) {
    setPage(null);
    setFailed(false);
    setRequest({ offset: nextOffset });
    setDiscoveryRefresh((current) => current + 1);
  }

  const items = page?.items ?? [];
  const counts = {
    active: items.filter(isActiveTest).length,
    done: items.filter(isFinishedTest).length,
  };
  const visibleItems = items.filter((item) => {
    if (filter === "active") return isActiveTest(item);
    if (filter === "done") return isFinishedTest(item);
    return true;
  });
  const latestRun = runs[0];

  async function retryDiscovery() {
    setRetryingDiscovery(true);
    try {
      await api.retryTaskCyberspaceDiscovery(taskId);
      setDiscoveryRefresh((current) => current + 1);
      toast.success("已安排重新发现，完成后刷新查看结果");
    } catch (error) {
      toast.error(`重新发现安排失败：${(error as Error).message}`);
    } finally {
      setRetryingDiscovery(false);
    }
  }

  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="flex flex-col gap-0 sm:max-w-xl">
        <SheetHeader>
          <SheetTitle>搜索候选</SheetTitle>
          <SheetDescription>查看本任务自动汇总的被动发现证据、测试状态与结果。</SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-medium text-sm">发现队列</h3>
            <div className="flex gap-2">
              <Button size="sm" variant="outline" disabled={retryingDiscovery} onClick={() => void retryDiscovery()}>
                {retryingDiscovery && <Spinner data-icon="inline-start" />}
                重新发现
              </Button>
              <Button size="sm" variant="outline" onClick={() => load(0)}>
                刷新
              </Button>
            </div>
          </div>
          {latestRun && (
            <div className="rounded-md border p-2 text-muted-foreground text-xs">
              最近发现：{discoveryRunStateLabel(latestRun.state)}
              · 第 {latestRun.attempt} 次 · {displayTime(latestRun.completed_at ?? latestRun.started_at)}
              {latestRun.warnings?.length ? ` · ${latestRun.warnings.join("；")}` : ""}
            </div>
          )}
          <div className="flex flex-wrap gap-2">
            {(
              [
                ["all", `全部 ${items.length}`],
                ["active", `测试中 ${counts.active}`],
                ["done", `已结束 ${counts.done}`],
              ] as const
            ).map(([value, label]) => (
              <Button key={value} size="sm" variant={filter === value ? "default" : "outline"} onClick={() => setFilter(value)}>
                {label}
              </Button>
            ))}
          </div>
          {failed && (
            <p role="alert" className="text-destructive text-sm">
              无法读取搜索候选，请刷新重试。
            </p>
          )}
          {!failed && !page && (
            <div role="status" className="flex items-center gap-2 text-muted-foreground text-sm">
              <Spinner /> 正在读取搜索候选
            </div>
          )}
          {page && page.items.length === 0 && <p className="text-muted-foreground text-sm">当前任务暂无搜索候选。</p>}
          {page && visibleItems.length > 0 && (
            <ul className="space-y-2">
              {visibleItems.map((item) => (
                <CandidateRow key={item.candidate_id} item={item} />
              ))}
            </ul>
          )}
          {page && items.length > 0 && visibleItems.length === 0 && (
            <p className="text-muted-foreground text-sm">当前筛选条件下没有候选。</p>
          )}
          {page && (offset > 0 || page.has_more) && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Button size="sm" variant="outline" disabled={offset === 0} onClick={() => load(Math.max(0, offset - page.limit))}>
                上一页
              </Button>
              <Button size="sm" variant="outline" disabled={!page.has_more} onClick={() => load(offset + page.limit)}>
                下一页
              </Button>
            </div>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
