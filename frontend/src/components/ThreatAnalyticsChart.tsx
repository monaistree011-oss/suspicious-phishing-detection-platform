import React from 'react';
import { Box, Typography } from '@mui/material';
import ShowChartRoundedIcon from '@mui/icons-material/ShowChartRounded';
import MemoryOutlinedIcon from '@mui/icons-material/MemoryOutlined';
import WorkspacePremiumOutlinedIcon from '@mui/icons-material/WorkspacePremiumOutlined';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  PolarAngleAxis,
  RadialBar,
  RadialBarChart,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from 'recharts';

export interface PipelineModelMetric {
  active: boolean;
  contribution: number;
  risk_score: number | null;
  detail: string;
}

export interface ThreatAnalyticsData {
  mode?: string;
  verdict?: string;
  label?: 0 | 1 | string;
  phishing_score?: number;
  score?: number;
  probs?: {
    safe?: number;
    benign?: number;
    suspicious?: number;
    phishing?: number;
    malware?: number;
  };
  fusion?: {
    fused_prob: number;
    label: 0 | 1;
    text: number | null;
    url: number | null;
    img: number | null;
    ocr: number | null;
  };
  model_contributions?: {
    bert?: PipelineModelMetric;
    resnet?: PipelineModelMetric;
    ocr?: PipelineModelMetric | number | null;
    top_contributor?: string;
    text?: number | null;
    url?: number | null;
    image?: number | null;
    ocr_score?: number | null;
    heuristics?: number | null;
    llm?: number | null;
  };
  ocr_text?: string | null;
  ocr?: { text?: string | null } | string | null;
}

interface ContributionItem {
  key: 'bert' | 'resnet' | 'ocr';
  name: 'BERT' | 'ResNet' | 'OCR';
  active: boolean;
  contribution: number;
  risk_score: number | null;
  color: string;
  detail: string;
}

const MODEL_COLORS: Record<ContributionItem['key'], string> = {
  bert: '#ea580c',
  resnet: '#2563eb',
  ocr: '#0d9488',
};

function getThreatTier(
  scorePct: number,
  verdict?: string,
  label?: 0 | 1 | string
): { label: string; color: string; bg: string; border: string } {
  const v = (verdict || '').toUpperCase();
  const l = typeof label === 'string' ? label.toLowerCase() : '';
  if (
    v === 'DANGEROUS' ||
    v === 'PHISHING' ||
    v === 'MALWARE' ||
    l === 'phishing' ||
    l === 'malware' ||
    scorePct >= 75
  ) {
    return {
      label: 'High Threat',
      color: '#ef4444',
      bg: 'rgba(239, 68, 68, 0.1)',
      border: 'rgba(239, 68, 68, 0.35)',
    };
  }
  if (v === 'SUSPICIOUS' || scorePct >= 48) {
    return {
      label: 'Moderate Risk',
      color: '#f59e0b',
      bg: 'rgba(245, 158, 11, 0.1)',
      border: 'rgba(245, 158, 11, 0.35)',
    };
  }
  if (v === 'INCONCLUSIVE' && scorePct >= 20) {
    return {
      label: 'Limited Signal',
      color: '#94a3b8',
      bg: 'rgba(148, 163, 184, 0.12)',
      border: 'rgba(148, 163, 184, 0.3)',
    };
  }
  return {
    label: 'Low Risk',
    color: '#10b981',
    bg: 'rgba(16, 185, 129, 0.1)',
    border: 'rgba(16, 185, 129, 0.35)',
  };
}

function isPipelineMetric(val: unknown): val is PipelineModelMetric {
  return (
    typeof val === 'object' &&
    val !== null &&
    'active' in val &&
    'contribution' in val &&
    typeof (val as PipelineModelMetric).active === 'boolean' &&
    typeof (val as PipelineModelMetric).contribution === 'number'
  );
}

function deriveEngineContributions(data: ThreatAnalyticsData): {
  items: ContributionItem[];
  topContributor: ContributionItem;
} {
  const mc = data.model_contributions || {};
  const fusion = data.fusion;

  if (isPipelineMetric(mc.bert) && isPipelineMetric(mc.resnet) && isPipelineMetric(mc.ocr)) {
    const items: ContributionItem[] = [
      {
        key: 'bert',
        name: 'BERT',
        active: mc.bert.active,
        contribution: Math.round(mc.bert.contribution * 10) / 10,
        risk_score: mc.bert.risk_score,
        color: MODEL_COLORS.bert,
        detail: mc.bert.detail,
      },
      {
        key: 'resnet',
        name: 'ResNet',
        active: mc.resnet.active,
        contribution: Math.round(mc.resnet.contribution * 10) / 10,
        risk_score: mc.resnet.risk_score,
        color: MODEL_COLORS.resnet,
        detail: mc.resnet.detail,
      },
      {
        key: 'ocr',
        name: 'OCR',
        active: mc.ocr.active,
        contribution: Math.round(mc.ocr.contribution * 10) / 10,
        risk_score: mc.ocr.risk_score,
        color: MODEL_COLORS.ocr,
        detail: mc.ocr.detail,
      },
    ];
    const matchedTop =
      items.find((i) => i.name.toLowerCase() === (mc.top_contributor || '').toLowerCase()) ||
      [...items].sort((a, b) => b.contribution - a.contribution)[0] ||
      items[0];
    return { items, topContributor: matchedTop };
  }

  const textOrUrlScore = mc.text ?? mc.url ?? fusion?.text ?? fusion?.url ?? mc.heuristics ?? null;
  const resnetScore = mc.image ?? fusion?.img ?? null;
  const legacyOcrVal = typeof mc.ocr === 'number' ? mc.ocr : mc.ocr_score ?? fusion?.ocr ?? null;

  const isThreat =
    data.label === 1 ||
    data.label === 'phishing' ||
    data.label === 'malware' ||
    data.verdict === 'DANGEROUS' ||
    data.verdict === 'SUSPICIOUS' ||
    (data.phishing_score ?? fusion?.fused_prob ?? 0) >= 0.5;

  const rawEngines: Array<{
    key: ContributionItem['key'];
    name: ContributionItem['name'];
    score: number | null;
    weight: number;
    detail: string;
  }> = [
    {
      key: 'bert',
      name: 'BERT',
      score: typeof textOrUrlScore === 'number' ? textOrUrlScore : null,
      weight: typeof textOrUrlScore === 'number' ? 1.0 : 0,
      detail: 'Text & URL transformer classifier',
    },
    {
      key: 'resnet',
      name: 'ResNet',
      score: typeof resnetScore === 'number' ? resnetScore : null,
      weight: typeof resnetScore === 'number' ? 0.45 : 0,
      detail: typeof resnetScore === 'number' ? 'Visual image classifier' : 'No image input',
    },
    {
      key: 'ocr',
      name: 'OCR',
      score: typeof legacyOcrVal === 'number' ? legacyOcrVal : null,
      weight: typeof legacyOcrVal === 'number' ? 0.35 : 0,
      detail: typeof legacyOcrVal === 'number' ? 'Extracted screenshot text' : 'No image input',
    },
  ];

  const strengths = rawEngines.map((eng) => {
    if (eng.score === null || eng.weight <= 0) return 0;
    const alignment = isThreat ? Math.max(0.05, eng.score) : Math.max(0.05, 1 - eng.score);
    return eng.weight * alignment;
  });

  const totalStrength = strengths.reduce((a, b) => a + b, 0);
  const percentages = rawEngines.map((eng, i) => {
    if (eng.score === null || totalStrength <= 0) return 0;
    return Math.round((strengths[i] / totalStrength) * 1000) / 10;
  });

  const activeIndices = rawEngines.map((e, idx) => (e.score !== null ? idx : -1)).filter((i) => i >= 0);
  if (activeIndices.length > 0) {
    const sum = percentages.reduce((a, b) => a + b, 0);
    const diff = Math.round((100 - sum) * 10) / 10;
    if (Math.abs(diff) > 0) {
      let maxIdx = activeIndices[0];
      for (const idx of activeIndices) {
        if (percentages[idx] > percentages[maxIdx]) maxIdx = idx;
      }
      percentages[maxIdx] = Math.max(0, Math.round((percentages[maxIdx] + diff) * 10) / 10);
    }
  }

  const items: ContributionItem[] = rawEngines.map((eng, idx) => ({
    key: eng.key,
    name: eng.name,
    active: eng.score !== null,
    contribution: percentages[idx],
    risk_score: eng.score !== null ? Math.round(Math.max(0, Math.min(1, eng.score)) * 1000) / 10 : null,
    color: MODEL_COLORS[eng.key],
    detail: eng.score !== null ? eng.detail : 'Not invoked',
  }));

  const topContributor = [...items].sort((a, b) => b.contribution - a.contribution)[0] || items[0];
  return { items, topContributor };
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{ payload?: Record<string, unknown> }>;
}

const GaugeTooltip: React.FC<CustomTooltipProps> = ({ active, payload }) => {
  if (!active || !payload?.length) return null;
  const entry = payload[0]?.payload as { tier?: string; value?: number } | undefined;
  if (!entry) return null;
  return (
    <Box
      sx={{
        px: 1.5,
        py: 1,
        borderRadius: 2,
        border: '1px solid var(--g-card-border)',
        background: 'var(--g-popover-bg)',
        boxShadow: 'var(--g-card-shadow)',
      }}
    >
      <Typography variant="caption" fontWeight={700} display="block">
        Threat Probability
      </Typography>
      <Typography variant="caption" color="text.secondary" sx={{ fontVariantNumeric: 'tabular-nums' }}>
        {entry.tier}: <strong>{Number(entry.value ?? 0).toFixed(1)}%</strong>
      </Typography>
    </Box>
  );
};

const ContributionTooltip: React.FC<CustomTooltipProps> = ({ active, payload }) => {
  if (!active || !payload?.length) return null;
  const item = payload[0]?.payload as ContributionItem | undefined;
  if (!item) return null;
  return (
    <Box
      sx={{
        px: 1.5,
        py: 1,
        maxWidth: 230,
        borderRadius: 2,
        border: '1px solid var(--g-card-border)',
        background: 'var(--g-popover-bg)',
        boxShadow: 'var(--g-card-shadow)',
      }}
    >
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        <Box
          sx={{
            width: 8,
            height: 8,
            borderRadius: '50%',
            bgcolor: item.color,
            flexShrink: 0,
          }}
        />
        <Typography variant="caption" fontWeight={700}>
          {item.name}
        </Typography>
      </Box>
      <Typography variant="caption" color="text.secondary" display="block" sx={{ mt: 0.25 }}>
        {item.detail}
      </Typography>
      <Typography variant="caption" display="block" sx={{ mt: 0.75, fontVariantNumeric: 'tabular-nums' }}>
        Share: <strong>{item.contribution.toFixed(0)}%</strong> · Risk:{' '}
        <strong>{item.active && item.risk_score !== null ? `${item.risk_score.toFixed(1)}%` : 'Not invoked'}</strong>
      </Typography>
    </Box>
  );
};

export const ThreatAnalyticsChart: React.FC<{ data: ThreatAnalyticsData }> = ({ data }) => {
  const rawScore =
    typeof data.phishing_score === 'number'
      ? data.phishing_score
      : typeof data.probs?.phishing === 'number'
        ? data.probs.phishing
        : typeof data.fusion?.fused_prob === 'number'
          ? data.fusion.fused_prob
          : null;

  if (rawScore === null) return null;

  const threatScore = Math.round(Math.max(0, Math.min(1, rawScore)) * 1000) / 10;
  const tier = getThreatTier(threatScore, data.verdict, data.label);
  const gaugeData = [{ name: 'Threat', value: threatScore, tier: tier.label, fill: tier.color }];
  const { items: modelItems, topContributor } = deriveEngineContributions(data);

  return (
    <Box
      sx={{
        p: { xs: 2, sm: 2.5 },
        borderRadius: 3,
        border: '1px solid var(--g-card-border)',
        background: 'var(--g-card)',
        display: 'grid',
        gap: 2,
      }}
    >
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 1,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <ShowChartRoundedIcon sx={{ color: '#ea580c', fontSize: 20 }} />
          <Typography variant="subtitle1" fontWeight={700}>
            Threat Score &amp; Model Contribution
          </Typography>
        </Box>
        <Box
          sx={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 0.75,
            px: 1.5,
            py: 0.5,
            borderRadius: 2,
            border: '1px solid rgba(234, 88, 12, 0.35)',
            background: 'rgba(234, 88, 12, 0.08)',
            color: '#ea580c',
          }}
        >
          <WorkspacePremiumOutlinedIcon sx={{ fontSize: 15 }} />
          <Typography variant="caption" fontWeight={700} sx={{ fontVariantNumeric: 'tabular-nums' }}>
            Top Driver: <strong>{topContributor.name}</strong> ({topContributor.contribution.toFixed(0)}%)
          </Typography>
        </Box>
      </Box>

      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', md: '5fr 7fr' },
          gap: 2,
          alignItems: 'stretch',
        }}
      >
        {/* Left: Threat Probability Radial Gauge */}
        <Box
          sx={{
            p: 2.25,
            borderRadius: 2.5,
            border: '1px solid var(--g-card-border)',
            background: 'var(--g-card-subtle)',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <Box
            sx={{
              width: '100%',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 1,
            }}
          >
            <Typography variant="body2" fontWeight={700}>
              Threat Probability
            </Typography>
            <Box
              sx={{
                px: 1.25,
                py: 0.25,
                borderRadius: 999,
                border: `1px solid ${tier.border}`,
                background: tier.bg,
              }}
            >
              <Typography variant="caption" fontWeight={700} sx={{ color: tier.color }}>
                {tier.label}
              </Typography>
            </Box>
          </Box>

          <Box sx={{ position: 'relative', width: '100%', maxWidth: 220, height: 170 }}>
            <ResponsiveContainer width="100%" height="100%">
              <RadialBarChart
                cx="50%"
                cy="55%"
                innerRadius="70%"
                outerRadius="95%"
                barSize={14}
                data={gaugeData}
                startAngle={220}
                endAngle={-40}
              >
                <PolarAngleAxis type="number" domain={[0, 100]} angleAxisId={0} tick={false} />
                <RadialBar
                  background={{ fill: 'var(--g-track)' }}
                  dataKey="value"
                  cornerRadius={10}
                  isAnimationActive={false}
                />
                <RechartsTooltip content={<GaugeTooltip />} />
              </RadialBarChart>
            </ResponsiveContainer>
            <Box
              sx={{
                pointerEvents: 'none',
                position: 'absolute',
                inset: 0,
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                pt: 1.5,
              }}
            >
              <Typography
                variant="h4"
                fontWeight={800}
                sx={{ fontVariantNumeric: 'tabular-nums', lineHeight: 1.1 }}
              >
                {threatScore.toFixed(1)}%
              </Typography>
              <Typography
                variant="caption"
                color="text.secondary"
                sx={{ fontSize: '0.68rem', letterSpacing: '0.06em', mt: 0.4 }}
              >
                0–100% SCALE
              </Typography>
            </Box>
          </Box>

          <Box
            sx={{
              width: '100%',
              display: 'flex',
              justifyContent: 'space-between',
              px: 1,
              fontSize: '0.72rem',
              color: 'text.secondary',
              fontVariantNumeric: 'tabular-nums',
            }}
          >
            <span>0% Safe</span>
            <span>50%</span>
            <span>100% Critical</span>
          </Box>
        </Box>

        {/* Right: Pipeline Model Contribution Breakdown */}
        <Box
          sx={{
            p: 2.25,
            borderRadius: 2.5,
            border: '1px solid var(--g-card-border)',
            background: 'var(--g-card-subtle)',
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
            gap: 1.5,
          }}
        >
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 1,
            }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
              <MemoryOutlinedIcon sx={{ fontSize: 16, color: 'text.secondary' }} />
              <Typography variant="body2" fontWeight={700}>
                Pipeline Model Contribution
              </Typography>
            </Box>
            <Typography variant="caption" color="text.secondary" sx={{ fontVariantNumeric: 'tabular-nums' }}>
              Share of Decision (%)
            </Typography>
          </Box>

          <Box sx={{ width: '100%', height: 154 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={modelItems}
                layout="vertical"
                margin={{ top: 4, right: 44, left: 4, bottom: 4 }}
                barCategoryGap="24%"
              >
                <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="var(--g-chart-grid)" />
                <XAxis
                  type="number"
                  domain={[0, 100]}
                  ticks={[0, 25, 50, 75, 100]}
                  tickFormatter={(v) => `${v}%`}
                  tick={{ fontSize: 11, fill: 'var(--g-chart-axis)' }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={62}
                  tick={{ fontSize: 12, fontWeight: 600, fill: 'var(--g-text)' }}
                  axisLine={false}
                  tickLine={false}
                />
                <RechartsTooltip
                  cursor={{ fill: 'var(--g-row-hover)' }}
                  content={<ContributionTooltip />}
                />
                <Bar dataKey="contribution" radius={[0, 6, 6, 0]} maxBarSize={22} isAnimationActive={false}>
                  {modelItems.map((entry) => (
                    <Cell key={entry.key} fill={entry.active ? entry.color : 'transparent'} />
                  ))}
                  <LabelList
                    dataKey="contribution"
                    position="right"
                    formatter={(val: unknown) => {
                      const num = Number(val);
                      return num > 0 ? `${num.toFixed(0)}%` : '';
                    }}
                    style={{ fontSize: 12, fontWeight: 700, fill: 'var(--g-text)' }}
                  />
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </Box>

          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', sm: 'repeat(3, 1fr)' },
              gap: 1.25,
              pt: 1.25,
              borderTop: '1px solid var(--g-divider)',
            }}
          >
            {modelItems.map((m) => (
              <Box
                key={m.key}
                sx={{
                  px: 1.5,
                  py: 1,
                  borderRadius: 2,
                  border: '1px solid var(--g-card-border)',
                  background: 'var(--g-card)',
                  opacity: m.active ? 1 : 0.65,
                }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 0.5 }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, minWidth: 0 }}>
                    <Box
                      sx={{
                        width: 8,
                        height: 8,
                        borderRadius: '50%',
                        bgcolor: m.active ? m.color : 'var(--g-text-dim)',
                        flexShrink: 0,
                      }}
                    />
                    <Typography variant="caption" fontWeight={700} noWrap>
                      {m.name}
                    </Typography>
                  </Box>
                  <Typography variant="caption" fontWeight={700} sx={{ fontVariantNumeric: 'tabular-nums' }}>
                    {m.contribution.toFixed(0)}%
                  </Typography>
                </Box>
                <Typography
                  variant="caption"
                  color="text.secondary"
                  display="block"
                  noWrap
                  sx={{ fontSize: '0.72rem', mt: 0.35, fontVariantNumeric: 'tabular-nums' }}
                >
                  {m.active && m.risk_score !== null ? `Risk: ${m.risk_score.toFixed(1)}%` : 'Not invoked'}
                </Typography>
              </Box>
            ))}
          </Box>
        </Box>
      </Box>
    </Box>
  );
};
