"use client";

import * as React from "react";

import { RefreshCwIcon, Undo2Icon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { AssetCandidate, AssetCandidateRelation, AssetCandidateStatus } from "@/lib/types";

const STATUS_LABELS: Record<AssetCandidateStatus, string> = {
  pending: "待确认",
  confirmed: "已加入测试资产",
  rejected: "已排除",
  reference: "仅记录",
};

const RELATION_LABELS: Record<AssetCandidateRelation, string> = {
  in_scope: "目标范围内",
  cross_root: "跨根域，待确认",
  external: "公共第三方",
};

function displayTime(value?: string): string {
  if (!value) return "未知";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

export function AssetCandidatesSheet({
  onChanged,
  onClose,
  taskId,
}: {
  onChanged: () => void;
  onClose: () => void;
  taskId: string;
}) {
  const [candidates, setCandidates] = React.useState<AssetCandidate[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");
  const [busyId, setBusyId] = React.useState<number | null>(null);
  const [step, setStep] = React.useState("");
  const [trafficId, setTrafficId] = React.useState("");
  const [rolling, setRolling] = React.useState(false);
  const [confirmRollback, setConfirmRollback] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const result = await api.assetCandidates(taskId);
      setCandidates(result.candidates);
      setTotal(result.total);
      setLoadError("");
    } catch (reason) {
      const message = String((reason as Error)?.message ?? reason);
      setLoadError(message);
      toast.error(`加载自动抽取候选失败：${message}`);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const decide = async (candidate: AssetCandidate, action: "confirm" | "reject") => {
    setBusyId(candidate.id);
    try {
      if (action === "confirm") {
        await api.confirmAssetCandidate(taskId, candidate.id);
        toast.success(`已确认 ${candidate.host} 并加入测试资产`);
      } else {
        await api.rejectAssetCandidate(taskId, candidate.id);
        toast.success(`已排除 ${candidate.host}`);
      }
      onChanged();
      await load();
    } catch (reason) {
      toast.error(`处理候选失败：${String((reason as Error)?.message ?? reason)}`);
    } finally {
      setBusyId(null);
    }
  };

  const rollback = async () => {
    setRolling(true);
    try {
      const result = await api.rollbackTaskAssets(taskId, {
        source: "auto_extract",
        created_by_step: step.trim(),
        traffic_id: trafficId.trim(),
      });
      toast.success(
        `已撤销 ${result.detached} 条自动关联，删除 ${result.deleted} 项无引用资产、${result.scopes_deleted} 条自动范围、${result.candidates_deleted} 条候选`,
      );
      setConfirmRollback(false);
      onChanged();
      await load();
    } catch (reason) {
      toast.error(`回滚自动抽取失败：${String((reason as Error)?.message ?? reason)}`);
    } finally {
      setRolling(false);
    }
  };

  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="w-full sm:max-w-3xl">
        <SheetHeader>
          <SheetTitle>自动抽取候选</SheetTitle>
          <SheetDescription>
            只有目标根域及子域、目标 IP 会自动进入测试资产；跨根域与第三方域名在这里等待确认，并在确认前不计入覆盖度。
          </SheetDescription>
        </SheetHeader>

        <div className="scrollbar-thin flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-4">
          <section className="space-y-3 rounded-lg border p-3">
            <div>
              <h3 className="font-medium text-sm">撤销自动入库</h3>
              <p className="mt-1 text-muted-foreground text-xs">
                只删除来源为“自动抽取”的关联、无其他任务或证据引用的自动资产、自动范围及待确认候选；人工确认的资产与范围会保留。可按步骤或流量缩小范围，留空则撤销本任务全部自动抽取结果。
              </p>
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              <Input
                aria-label="创建步骤"
                placeholder="创建步骤（可选）"
                value={step}
                onChange={(event) => setStep(event.target.value)}
                className="font-mono text-xs"
              />
              <Input
                aria-label="流量 ID"
                placeholder="流量 ID（可选）"
                value={trafficId}
                onChange={(event) => setTrafficId(event.target.value)}
                className="font-mono text-xs"
              />
            </div>
            <Button variant="outline" size="sm" disabled={rolling} onClick={() => setConfirmRollback(true)}>
              <Undo2Icon data-icon="inline-start" />
              撤销自动抽取结果
            </Button>
          </section>

          <div className="flex items-center justify-between gap-2">
            <p className="text-muted-foreground text-xs">
              共 {total} 条候选{loading ? "，加载中" : ""}
            </p>
            <Button size="sm" variant="outline" onClick={() => void load()} disabled={loading}>
              <RefreshCwIcon data-icon="inline-start" className={loading ? "animate-spin" : ""} />
              刷新
            </Button>
          </div>

          {loadError ? (
            <p className="text-destructive text-sm [overflow-wrap:anywhere]">加载失败：{loadError}</p>
          ) : null}

          {loading && candidates.length === 0 ? (
            <div className="flex justify-center py-12">
              <Spinner />
            </div>
          ) : null}

          {!loading && !loadError && candidates.length === 0 ? (
            <p className="rounded-lg border border-dashed px-4 py-10 text-center text-muted-foreground text-sm">
              当前没有自动抽取候选
            </p>
          ) : null}

          {candidates.length > 0 ? (
            <ul className="space-y-2">
              {candidates.map((candidate) => {
                const busy = busyId === candidate.id;
                return (
                  <li key={candidate.id} className="rounded-lg border p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="break-all font-medium font-mono text-sm">{candidate.host}</span>
                      <Badge variant="outline">{candidate.kind === "domain" ? "域名" : "IP"}</Badge>
                      <Badge variant={candidate.status === "pending" ? "secondary" : "outline"}>
                        {STATUS_LABELS[candidate.status] ?? candidate.status}
                      </Badge>
                      <Badge variant={candidate.relation === "cross_root" ? "secondary" : "outline"}>
                        {RELATION_LABELS[candidate.relation] ?? candidate.relation}
                      </Badge>
                    </div>
                    <div className="mt-2 space-y-1 text-muted-foreground text-xs">
                      {candidate.root_domain ? <p>根域：{candidate.root_domain}</p> : null}
                      <p>
                        首次发现 {displayTime(candidate.first_seen)} · 最近更新 {displayTime(candidate.updated_at)}
                      </p>
                      <p>
                        来源 {candidate.source}
                        {candidate.created_by_step ? ` · 步骤 ${candidate.created_by_step}` : ""}
                        {candidate.traffic_id ? ` · 流量 ${candidate.traffic_id}` : ""}
                      </p>
                      {candidate.evidence.length > 0 ? (
                        <div>
                          <span>证据：</span>
                          <ul className="mt-1 list-disc space-y-1 pl-5 text-foreground">
                            {candidate.evidence.map((item) => (
                              <li key={`${candidate.id}-${item}`} className="[overflow-wrap:anywhere]">
                                {item}
                              </li>
                            ))}
                          </ul>
                        </div>
                      ) : null}
                    </div>
                    {candidate.status === "pending" && candidate.relation !== "external" ? (
                      <div className="mt-3 flex flex-wrap gap-2">
                        <Button size="sm" disabled={busy} onClick={() => void decide(candidate, "confirm")}>
                          {busy ? <Spinner data-icon="inline-start" /> : null}
                          确认并加入测试资产
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={busy}
                          onClick={() => void decide(candidate, "reject")}
                        >
                          排除
                        </Button>
                      </div>
                    ) : null}
                    {candidate.status === "reference" ? (
                      <p className="mt-2 text-muted-foreground text-xs">公共第三方仅作记录，不进入测试范围与覆盖度。</p>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          ) : null}
        </div>

        <AlertDialog open={confirmRollback} onOpenChange={(open) => !open && !rolling && setConfirmRollback(false)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>撤销自动抽取结果？</AlertDialogTitle>
              <AlertDialogDescription>
                {step.trim() || trafficId.trim()
                  ? "将撤销符合当前步骤、流量筛选条件的自动抽取结果。此操作不可恢复。"
                  : "当前未填写步骤或流量筛选，将撤销本任务全部自动抽取结果。此操作不可恢复。"}
                人工确认的候选、人工资产与自动资产在其他任务中的关联会保留。
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={rolling}>取消</AlertDialogCancel>
              <AlertDialogAction
                variant="destructive"
                disabled={rolling}
                onClick={(event) => {
                  event.preventDefault();
                  void rollback();
                }}
              >
                {rolling ? <Spinner data-icon="inline-start" /> : null}
                {rolling ? "撤销中" : "确认撤销"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </SheetContent>
    </Sheet>
  );
}
