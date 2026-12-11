import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  MenuItem,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from '@mui/material';
import ArrowBackRoundedIcon from '@mui/icons-material/ArrowBackRounded';
import StorageOutlinedIcon from '@mui/icons-material/StorageOutlined';
import PlayArrowRoundedIcon from '@mui/icons-material/PlayArrowRounded';
import CheckCircleOutlineRoundedIcon from '@mui/icons-material/CheckCircleOutlineRounded';
import HighlightOffRoundedIcon from '@mui/icons-material/HighlightOffRounded';
import OpenInNewRoundedIcon from '@mui/icons-material/OpenInNewRounded';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  type DatasetRecord,
  type DatasetSummary,
  type EvaluationReport,
  evaluateDataset,
  extractApiError,
  getDatasetSamples,
  getDatasetSummary,
} from '../api/multimodalApi';

const TYPE_TO_SCANNER_MODE: Record<DatasetRecord['type'], string> = {
  url: 'urls',
  email: 'emails',
  sms: 'sms',
  script: 'script',
};

export const DatasetPage: React.FC = () => {
  const navigate = useNavigate();

  const [summary, setSummary] = useState<DatasetSummary | null>(null);
  const [samples, setSamples] = useState<DatasetRecord[]>([]);
  const [filteredTotal, setFilteredTotal] = useState(0);
  const [loadingSamples, setLoadingSamples] = useState(true);
  const [error, setError] = useState('');

  // Sample browser filters
  const [typeFilter, setTypeFilter] = useState<'all' | 'url' | 'email' | 'sms' | 'script'>('all');
  const [labelFilter, setLabelFilter] = useState<'all' | 'phishing' | 'benign'>('all');
  const [splitFilter, setSplitFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [offset, setOffset] = useState(0);
  const limit = 20;

  // Benchmark evaluator controls
  const [evalType, setEvalType] = useState<'all' | 'url' | 'email' | 'sms' | 'script'>('all');
  const [evalSplit, setEvalSplit] = useState<string>('all');
  const [evalLimit, setEvalLimit] = useState<number>(20);
  const [evaluating, setEvaluating] = useState(false);
  const [evalError, setEvalError] = useState('');
  const [report, setReport] = useState<EvaluationReport | null>(null);

  useEffect(() => {
    getDatasetSummary()
      .then((data) => setSummary(data))
      .catch((err) => setError(extractApiError(err)));
  }, []);

  const fetchSamples = useCallback(async () => {
    setLoadingSamples(true);
    setError('');
    try {
      const data = await getDatasetSamples({
        type: typeFilter,
        label: labelFilter,
        split: splitFilter,
        q: searchQuery.trim(),
        limit,
        offset,
      });
      setSamples(data.items);
      setFilteredTotal(data.filtered_total);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoadingSamples(false);
    }
  }, [typeFilter, labelFilter, splitFilter, searchQuery, offset]);

  useEffect(() => {
    void fetchSamples();
  }, [fetchSamples]);

  const runBenchmark = async () => {
    setEvaluating(true);
    setEvalError('');
    try {
      const data = await evaluateDataset({
        type: evalType,
        split: evalSplit,
        limit: evalLimit,
      });
      setReport(data);
    } catch (err) {
      setEvalError(extractApiError(err));
    } finally {
      setEvaluating(false);
    }
  };

  const testInScanner = (item: DatasetRecord) => {
    navigate('/detection', {
      state: {
        prefillMode: TYPE_TO_SCANNER_MODE[item.type] || 'text',
        prefillQuery: item.content,
        autoRun: true,
      },
    });
  };

  const totalPages = Math.max(1, Math.ceil(filteredTotal / limit));
  const currentPage = Math.floor(offset / limit) + 1;

  return (
    <Box sx={{ maxWidth: 1120, mx: 'auto', display: 'grid', gap: 3 }}>
      <Box
        sx={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 2,
          flexWrap: 'wrap',
        }}
      >
        <Box sx={{ display: 'flex', gap: 2, alignItems: 'center' }}>
          <StorageOutlinedIcon sx={{ color: 'primary.main', fontSize: 34 }} />
          <Box>
            <Typography variant="h4" sx={{ fontWeight: 750 }}>
              Benchmark Datasets &amp; Evaluation
            </Typography>
            <Typography color="text.secondary" variant="body2">
              {summary
                ? `${summary.total_records} labeled samples · ${summary.breakdown.phishing} phishing · ${summary.breakdown.benign} benign · URL (${summary.breakdown.by_type.url}) · Email (${summary.breakdown.by_type.email}) · SMS (${summary.breakdown.by_type.sms}) · Script (${summary.breakdown.by_type.script})`
                : 'Loading labeled benchmark corpus across URL, Email, SMS, and Script modalities...'}
            </Typography>
          </Box>
        </Box>
        <Button
          variant="outlined"
          startIcon={<ArrowBackRoundedIcon />}
          onClick={() => navigate('/detection')}
          sx={{ whiteSpace: 'nowrap', flexShrink: 0 }}
        >
          Back to Scanner
        </Button>
      </Box>

      {/* Evaluation Benchmark Runner */}
      <Box className="glass-card" sx={{ p: { xs: 2, md: 3 }, borderRadius: 3 }}>
        <Box
          sx={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'flex-start',
            gap: 2,
            flexWrap: 'wrap',
            mb: 2.5,
          }}
        >
          <Box>
            <Typography variant="h6" fontWeight={700}>
              Pipeline Benchmark Runner
            </Typography>
            <Typography variant="body2" color="text.secondary">
              Run a stratified phishing/benign batch through the multimodal detection rules and compute live metrics.
            </Typography>
          </Box>
          <Button
            variant="contained"
            onClick={runBenchmark}
            disabled={evaluating}
            startIcon={evaluating ? <CircularProgress size={16} color="inherit" /> : <PlayArrowRoundedIcon />}
            sx={{ whiteSpace: 'nowrap', flexShrink: 0 }}
          >
            {evaluating ? 'Evaluating...' : 'Run Benchmark'}
          </Button>
        </Box>

        <Box
          sx={{
            display: 'grid',
            gridTemplateColumns: { xs: '1fr', sm: 'repeat(3, 1fr)' },
            gap: 2,
          }}
        >
          <TextField
            select
            size="small"
            label="Modality"
            value={evalType}
            onChange={(e) => setEvalType(e.target.value as typeof evalType)}
          >
            <MenuItem value="all">All Modalities (Mixed)</MenuItem>
            <MenuItem value="url">URLs</MenuItem>
            <MenuItem value="email">Emails</MenuItem>
            <MenuItem value="sms">SMS / Smishing</MenuItem>
            <MenuItem value="script">Scripts &amp; XSS</MenuItem>
          </TextField>

          <TextField
            select
            size="small"
            label="Dataset Split"
            value={evalSplit}
            onChange={(e) => setEvalSplit(e.target.value)}
          >
            <MenuItem value="all">All Splits</MenuItem>
            <MenuItem value="train">Train</MenuItem>
            <MenuItem value="val">Validation</MenuItem>
            <MenuItem value="test">Test</MenuItem>
          </TextField>

          <TextField
            select
            size="small"
            label="Batch Size"
            value={evalLimit}
            onChange={(e) => setEvalLimit(Number(e.target.value))}
          >
            <MenuItem value={10}>10 samples</MenuItem>
            <MenuItem value={20}>20 samples</MenuItem>
            <MenuItem value={40}>40 samples</MenuItem>
            <MenuItem value={60}>60 samples</MenuItem>
          </TextField>
        </Box>

        {evalError && (
          <Alert severity="error" sx={{ mt: 2 }}>
            {evalError}
          </Alert>
        )}

        {report && (
          <Box sx={{ mt: 3, pt: 2.5, borderTop: '1px solid var(--g-divider)', display: 'grid', gap: 2.5 }}>
            <Box
              sx={{
                display: 'grid',
                gridTemplateColumns: { xs: 'repeat(2, 1fr)', md: 'repeat(5, 1fr)' },
                gap: 2,
              }}
            >
              {[
                { label: 'Accuracy', value: `${(report.accuracy * 100).toFixed(1)}%` },
                { label: 'Precision', value: `${(report.precision * 100).toFixed(1)}%` },
                { label: 'Recall', value: `${(report.recall * 100).toFixed(1)}%` },
                { label: 'F1 Score', value: `${(report.f1_score * 100).toFixed(1)}%` },
                { label: 'Avg Latency', value: `${report.avg_latency_ms} ms` },
              ].map((stat) => (
                <Box
                  key={stat.label}
                  sx={{
                    p: 1.5,
                    borderRadius: 2,
                    border: '1px solid var(--g-card-border)',
                    background: 'var(--g-card-subtle)',
                  }}
                >
                  <Typography variant="caption" color="text.secondary">
                    {stat.label}
                  </Typography>
                  <Typography
                    variant="h5"
                    fontWeight={750}
                    sx={{ fontVariantNumeric: 'tabular-nums' }}
                  >
                    {stat.value}
                  </Typography>
                </Box>
              ))}
            </Box>

            <Box
              sx={{
                display: 'grid',
                gridTemplateColumns: { xs: '1fr', md: '7fr 5fr' },
                gap: 2,
                alignItems: 'stretch',
              }}
            >
              <Box
                sx={{
                  p: 2,
                  borderRadius: 2,
                  border: '1px solid var(--g-card-border)',
                  background: 'var(--g-card)',
                }}
              >
                <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
                  <Typography variant="caption" fontWeight={700} color="text.secondary">
                    Confusion Matrix Breakdown ({report.correct}/{report.sample_size} correct)
                  </Typography>
                  <Typography variant="caption" color="text.secondary" sx={{ fontVariantNumeric: 'tabular-nums' }}>
                    Total {report.total_latency_ms} ms
                  </Typography>
                </Box>
                <Box sx={{ width: '100%', height: 150 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={[
                        { name: 'True Pos (TP)', count: report.confusion_matrix.tp, fill: '#00bc7d' },
                        { name: 'True Neg (TN)', count: report.confusion_matrix.tn, fill: '#38bdf8' },
                        { name: 'False Pos (FP)', count: report.confusion_matrix.fp, fill: '#f59e0b' },
                        { name: 'False Neg (FN)', count: report.confusion_matrix.fn, fill: '#f87171' },
                      ]}
                      layout="vertical"
                      margin={{ top: 4, right: 32, left: 6, bottom: 4 }}
                      barCategoryGap="22%"
                    >
                      <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="var(--g-chart-grid)" />
                      <XAxis
                        type="number"
                        allowDecimals={false}
                        tick={{ fontSize: 10, fill: 'var(--g-chart-axis)' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        type="category"
                        dataKey="name"
                        width={102}
                        tick={{ fontSize: 11, fontWeight: 600, fill: 'var(--g-text)' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <RechartsTooltip
                        cursor={{ fill: 'var(--g-row-hover)' }}
                        contentStyle={{
                          background: 'var(--g-popover-bg)',
                          border: '1px solid var(--g-card-border)',
                          borderRadius: 8,
                          fontSize: 12,
                          color: 'var(--g-text)',
                        }}
                      />
                      <Bar dataKey="count" radius={[0, 6, 6, 0]} maxBarSize={18} isAnimationActive={false}>
                        {[
                          { key: 'tp', fill: '#00bc7d' },
                          { key: 'tn', fill: '#38bdf8' },
                          { key: 'fp', fill: '#f59e0b' },
                          { key: 'fn', fill: '#f87171' },
                        ].map((entry) => (
                          <Cell key={entry.key} fill={entry.fill} />
                        ))}
                        <LabelList
                          dataKey="count"
                          position="right"
                          style={{ fontSize: 11, fontWeight: 700, fill: 'var(--g-text)' }}
                        />
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </Box>
              </Box>

              {summary && (
                <Box
                  sx={{
                    p: 2,
                    borderRadius: 2,
                    border: '1px solid var(--g-card-border)',
                    background: 'var(--g-card)',
                  }}
                >
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
                    <Typography variant="caption" fontWeight={700} color="text.secondary">
                      Benchmark Corpus Composition
                    </Typography>
                    <Typography variant="caption" color="text.secondary" sx={{ fontVariantNumeric: 'tabular-nums' }}>
                      {summary.total_records} records
                    </Typography>
                  </Box>
                  <Box sx={{ width: '100%', height: 150 }}>
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart
                        data={[
                          { name: 'URLs', count: summary.breakdown.by_type.url, fill: '#38bdf8' },
                          { name: 'Scripts', count: summary.breakdown.by_type.script, fill: '#a855f7' },
                          { name: 'SMS', count: summary.breakdown.by_type.sms, fill: '#f59e0b' },
                          { name: 'Emails', count: summary.breakdown.by_type.email, fill: '#00bc7d' },
                        ]}
                        layout="vertical"
                        margin={{ top: 4, right: 36, left: 6, bottom: 4 }}
                        barCategoryGap="22%"
                      >
                        <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="var(--g-chart-grid)" />
                        <XAxis
                          type="number"
                          allowDecimals={false}
                          tick={{ fontSize: 10, fill: 'var(--g-chart-axis)' }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <YAxis
                          type="category"
                          dataKey="name"
                          width={64}
                          tick={{ fontSize: 11, fontWeight: 600, fill: 'var(--g-text)' }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <RechartsTooltip
                          cursor={{ fill: 'var(--g-row-hover)' }}
                          contentStyle={{
                            background: 'var(--g-popover-bg)',
                            border: '1px solid var(--g-card-border)',
                            borderRadius: 8,
                            fontSize: 12,
                            color: 'var(--g-text)',
                          }}
                        />
                        <Bar dataKey="count" radius={[0, 6, 6, 0]} maxBarSize={18} isAnimationActive={false}>
                          {[
                            { key: 'url', fill: '#38bdf8' },
                            { key: 'script', fill: '#a855f7' },
                            { key: 'sms', fill: '#f59e0b' },
                            { key: 'email', fill: '#00bc7d' },
                          ].map((entry) => (
                            <Cell key={entry.key} fill={entry.fill} />
                          ))}
                          <LabelList
                            dataKey="count"
                            position="right"
                            style={{ fontSize: 11, fontWeight: 700, fill: 'var(--g-text)' }}
                          />
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </Box>
                </Box>
              )}
            </Box>

            <TableContainer sx={{ maxHeight: 320, border: '1px solid var(--g-card-border)', borderRadius: 2 }}>
              <Table size="small" stickyHeader>
                <TableHead>
                  <TableRow>
                    <TableCell>ID</TableCell>
                    <TableCell>Type</TableCell>
                    <TableCell>Sample Preview</TableCell>
                    <TableCell>Truth</TableCell>
                    <TableCell>Predicted</TableCell>
                    <TableCell align="right">Risk</TableCell>
                    <TableCell align="right">Latency</TableCell>
                    <TableCell>Outcome</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {report.results.map((row) => (
                    <TableRow key={row.id} hover>
                      <TableCell className="font-mono" sx={{ fontSize: '12px', whiteSpace: 'nowrap' }}>
                        {row.id}
                      </TableCell>
                      <TableCell sx={{ textTransform: 'uppercase', fontSize: '12px' }}>
                        {row.type}
                      </TableCell>
                      <TableCell
                        sx={{
                          maxWidth: 320,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                          fontSize: '12.5px',
                        }}
                      >
                        {row.content}
                      </TableCell>
                      <TableCell sx={{ fontSize: '12.5px' }}>{row.ground_truth}</TableCell>
                      <TableCell sx={{ fontSize: '12.5px' }}>{row.predicted}</TableCell>
                      <TableCell align="right" sx={{ fontVariantNumeric: 'tabular-nums', fontSize: '12.5px' }}>
                        {Math.round(row.phishing_score * 100)}%
                      </TableCell>
                      <TableCell align="right" sx={{ fontVariantNumeric: 'tabular-nums', fontSize: '12.5px' }}>
                        {row.latency_ms} ms
                      </TableCell>
                      <TableCell sx={{ whiteSpace: 'nowrap' }}>
                        <Box
                          sx={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: 0.5,
                            color: row.correct ? 'success.main' : 'error.main',
                            fontSize: '12.5px',
                            fontWeight: 600,
                          }}
                        >
                          {row.correct ? (
                            <CheckCircleOutlineRoundedIcon sx={{ fontSize: 16 }} />
                          ) : (
                            <HighlightOffRoundedIcon sx={{ fontSize: 16 }} />
                          )}
                          <span>{row.correct ? 'Match' : 'Miss'}</span>
                        </Box>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          </Box>
        )}
      </Box>

      {/* Dataset Sample Browser */}
      <Box className="glass-card" sx={{ p: { xs: 2, md: 3 }, borderRadius: 3 }}>
        <Typography variant="h6" fontWeight={700} sx={{ mb: 2 }}>
          Dataset Samples ({filteredTotal})
        </Typography>

        <Box
          sx={{
            display: 'grid',
            gridTemplateColumns: { xs: '1fr', md: '2fr 1fr 1fr 1fr' },
            gap: 1.5,
            mb: 2.5,
          }}
        >
          <TextField
            size="small"
            label="Search content or sample ID"
            placeholder="Filter by keyword, URL, or ID..."
            value={searchQuery}
            onChange={(e) => {
              setSearchQuery(e.target.value);
              setOffset(0);
            }}
          />

          <TextField
            select
            size="small"
            label="Type"
            value={typeFilter}
            onChange={(e) => {
              setTypeFilter(e.target.value as typeof typeFilter);
              setOffset(0);
            }}
          >
            <MenuItem value="all">All Types</MenuItem>
            <MenuItem value="url">URL</MenuItem>
            <MenuItem value="email">Email</MenuItem>
            <MenuItem value="sms">SMS</MenuItem>
            <MenuItem value="script">Script</MenuItem>
          </TextField>

          <TextField
            select
            size="small"
            label="Ground Truth"
            value={labelFilter}
            onChange={(e) => {
              setLabelFilter(e.target.value as typeof labelFilter);
              setOffset(0);
            }}
          >
            <MenuItem value="all">All Labels</MenuItem>
            <MenuItem value="phishing">Phishing</MenuItem>
            <MenuItem value="benign">Benign</MenuItem>
          </TextField>

          <TextField
            select
            size="small"
            label="Split"
            value={splitFilter}
            onChange={(e) => {
              setSplitFilter(e.target.value);
              setOffset(0);
            }}
          >
            <MenuItem value="all">All Splits</MenuItem>
            <MenuItem value="train">Train</MenuItem>
            <MenuItem value="val">Validation</MenuItem>
            <MenuItem value="test">Test</MenuItem>
          </TextField>
        </Box>

        {error && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {error}
          </Alert>
        )}

        {loadingSamples ? (
          <Box sx={{ py: 5, display: 'flex', justifyContent: 'center' }}>
            <CircularProgress size={26} />
          </Box>
        ) : samples.length === 0 ? (
          <Typography color="text.secondary" sx={{ py: 4, textAlign: 'center' }}>
            No dataset samples match your current filters.
          </Typography>
        ) : (
          <TableContainer sx={{ border: '1px solid var(--g-card-border)', borderRadius: 2 }}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>ID</TableCell>
                  <TableCell>Type</TableCell>
                  <TableCell>Label</TableCell>
                  <TableCell>Split</TableCell>
                  <TableCell>Content</TableCell>
                  <TableCell align="right">Action</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {samples.map((item) => (
                  <TableRow key={item.id} hover>
                    <TableCell className="font-mono" sx={{ fontSize: '12px', whiteSpace: 'nowrap' }}>
                      {item.id}
                    </TableCell>
                    <TableCell sx={{ textTransform: 'uppercase', fontSize: '12px' }}>
                      {item.type}
                    </TableCell>
                    <TableCell
                      sx={{
                        fontSize: '12.5px',
                        fontWeight: 600,
                        color: item.label === 'phishing' ? 'error.main' : 'success.main',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {item.label}
                    </TableCell>
                    <TableCell sx={{ fontSize: '12.5px' }}>{item.split}</TableCell>
                    <TableCell
                      sx={{
                        maxWidth: 420,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                        fontSize: '12.5px',
                      }}
                      title={item.content}
                    >
                      {item.content}
                    </TableCell>
                    <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                      <Button
                        size="small"
                        variant="outlined"
                        endIcon={<OpenInNewRoundedIcon sx={{ fontSize: 14 }} />}
                        onClick={() => testInScanner(item)}
                        sx={{ whiteSpace: 'nowrap' }}
                      >
                        Test in Scanner
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        )}

        {filteredTotal > limit && (
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mt: 2 }}>
            <Typography variant="caption" color="text.secondary" sx={{ fontVariantNumeric: 'tabular-nums' }}>
              Page {currentPage} of {totalPages}
            </Typography>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <Button
                size="small"
                variant="outlined"
                disabled={offset === 0}
                onClick={() => setOffset((prev) => Math.max(0, prev - limit))}
              >
                Previous
              </Button>
              <Button
                size="small"
                variant="outlined"
                disabled={offset + limit >= filteredTotal}
                onClick={() => setOffset((prev) => prev + limit)}
              >
                Next
              </Button>
            </Box>
          </Box>
        )}
      </Box>
    </Box>
  );
};
