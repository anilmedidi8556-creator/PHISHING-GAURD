import React, { useState, useEffect, useCallback } from 'react';
import {
  Network,
  Play,
  Square,
  RefreshCw,
  Sliders,
  ShieldCheck,
  Server,
  Building2,
  HardDrive,
  Activity,
  Layers,
  ArrowUpRight,
  CheckCircle2,
  AlertCircle,
  Database,
  BarChart3,
  Cpu,
  Lock,
  Zap,
} from 'lucide-react';
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
} from 'recharts';
import { Sidebar } from '../../components/layout/Sidebar';
import { TopNav } from '../../components/layout/TopNav';
import { Card, CardContent, CardHeader, CardTitle } from '../../components/ui/Card';
import { Badge } from '../../components/ui/Badge';
import { federatedApi } from '../../api/federated';
import {
  FederatedOverview,
  TrainingJob,
  RoundMetric,
  ClientMetric,
  FederatedModelInfo,
  SecurityEvent,
  TrainingConfig,
  CommunicationOverheadItem,
  StrategyComparison,
} from '../../types/federated';

export const FederatedLearningPage: React.FC = () => {
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
  const [overview, setOverview] = useState<FederatedOverview | null>(null);
  const [jobs, setJobs] = useState<TrainingJob[]>([]);
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [rounds, setRounds] = useState<RoundMetric[]>([]);
  const [clientMetrics, setClientMetrics] = useState<ClientMetric[]>([]);
  const [models, setModels] = useState<FederatedModelInfo[]>([]);
  const [securityEvents, setSecurityEvents] = useState<SecurityEvent[]>([]);
  const [overhead, setOverhead] = useState<CommunicationOverheadItem[]>([]);
  const [comparison, setComparison] = useState<StrategyComparison | null>(null);
  const [loading, setLoading] = useState(false);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  // Form config
  const [config, setConfig] = useState<TrainingConfig>({
    strategy: 'fedavg',
    num_rounds: 10,
    epochs_per_round: 3,
    learning_rate: 0.001,
    batch_size: 32,
    proximal_mu: 0.1,
    partition_method: 'iid',
    data_type: 'email',
    max_norm: 10.0,
    seed: 42,
  });

  const fetchData = useCallback(async () => {
    try {
      const [ov, jList, mList, sec, comp] = await Promise.all([
        federatedApi.getOverview(),
        federatedApi.getJobs(10),
        federatedApi.getModels(),
        federatedApi.getSecurityEvents(undefined, 20),
        federatedApi.getComparison(),
      ]);
      setOverview(ov);
      setJobs(jList);
      setModels(mList);
      setSecurityEvents(sec);
      setComparison(comp);

      // Select latest job by default if none selected
      if (!selectedJobId && jList.length > 0) {
        setSelectedJobId(jList[0].id);
      }
    } catch (err) {
      console.error('Failed to fetch federated data:', err);
    }
  }, [selectedJobId]);

  const fetchJobDetails = useCallback(async (jobId: string) => {
    try {
      const [rData, cData, ovh] = await Promise.all([
        federatedApi.getJobRounds(jobId),
        federatedApi.getClientMetrics(jobId),
        federatedApi.getCommunicationOverhead(jobId),
      ]);
      setRounds(rData);
      setClientMetrics(cData);
      setOverhead(ovh);
    } catch (err) {
      console.error('Failed to fetch job details:', err);
    }
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 8000);
    return () => clearInterval(interval);
  }, [fetchData]);

  useEffect(() => {
    if (selectedJobId) {
      fetchJobDetails(selectedJobId);
    }
  }, [selectedJobId, fetchJobDetails]);

  const handlePartition = async () => {
    setLoading(true);
    setActionMessage(null);
    try {
      const res = await federatedApi.partitionData({
        method: config.partition_method,
        seed: config.seed,
      });
      setActionMessage(
        `Partitioning complete (${res.method.toUpperCase()}): 3 organisations prepared with isolated train/val/test splits.`
      );
      fetchData();
    } catch (err: any) {
      setActionMessage(`Partitioning error: ${err?.response?.data?.detail || err.message}`);
    } finally {
      setLoading(false);
    }
  };

  const handleStartTraining = async () => {
    setLoading(true);
    setActionMessage(null);
    try {
      const res = await federatedApi.startTraining(config);
      setActionMessage(`Training started! Job ID: ${res.job_id}. Status: ${res.status}`);
      setSelectedJobId(res.job_id);
      fetchData();
    } catch (err: any) {
      setActionMessage(`Start error: ${err?.response?.data?.detail || err.message}`);
    } finally {
      setLoading(false);
    }
  };

  const handleStopTraining = async () => {
    try {
      await federatedApi.stopTraining();
      setActionMessage('Graceful stop requested. The orchestrator will finalize after current round.');
      fetchData();
    } catch (err: any) {
      setActionMessage(`Stop error: ${err?.response?.data?.detail || err.message}`);
    }
  };

  const handleDeploy = async (modelId: string) => {
    try {
      await federatedApi.deployModel(modelId);
      setActionMessage(`Model successfully deployed into active gateway pipeline.`);
      fetchData();
    } catch (err: any) {
      setActionMessage(`Deploy error: ${err?.response?.data?.detail || err.message}`);
    }
  };

  const handleRollback = async (modelId: string) => {
    try {
      await federatedApi.rollbackModel(modelId);
      setActionMessage(`Model rolled back.`);
      fetchData();
    } catch (err: any) {
      setActionMessage(`Rollback error: ${err?.response?.data?.detail || err.message}`);
    }
  };

  // Prepare client-specific round metrics for multi-line comparison
  const clientDataByRound: Record<number, Record<string, number>> = {};
  clientMetrics.forEach((cm) => {
    if (!clientDataByRound[cm.round_number]) {
      clientDataByRound[cm.round_number] = { round: cm.round_number };
    }
    const cleanOrg = cm.org_name.replace('organisation_', 'Org-').toUpperCase();
    clientDataByRound[cm.round_number][`${cleanOrg}_acc`] = Number((cm.val_accuracy || 0).toFixed(4));
    clientDataByRound[cm.round_number][`${cleanOrg}_loss`] = Number((cm.val_loss || 0).toFixed(4));
  });
  const clientChartData = Object.values(clientDataByRound).sort((a, b) => a.round - b.round);

  return (
    <div className="flex h-screen bg-[#F4F8FF] text-[#172B4D] overflow-hidden font-sans">
      <Sidebar isMobileOpen={isMobileMenuOpen} onMobileClose={() => setIsMobileMenuOpen(false)} />

      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <TopNav
          title="Federated Learning Hub"
          subtitle="Collaborative Multi-Organisation Threat Intelligence (Flower / FedAvg / FedProx)"
          onMobileMenuToggle={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        />

        <main className="flex-1 overflow-y-auto p-4 md:p-6 space-y-6">
          {/* Header */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#DCE6F1] pb-4">
            <div>
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-xl bg-blue-100 border border-blue-200 flex items-center justify-center text-[#2563EB]">
                  <Network className="w-6 h-6" />
                </div>
                <div>
                  <h1 className="text-2xl font-bold tracking-tight text-[#163B70] flex items-center gap-3">
                    Federated Learning Defense Hub
                    <Badge variant="info" className="text-xs uppercase font-mono">
                      Phase 4
                    </Badge>
                  </h1>
                  <p className="text-xs text-slate-500">
                    Collaborative threat intelligence sharing across 3 simulated organizations using Flower, FedAvg & FedProx
                  </p>
                </div>
              </div>
            </div>

            <div className="flex items-center gap-3">
              <button
                onClick={fetchData}
                className="flex items-center gap-2 px-3 py-1.5 bg-white hover:bg-slate-50 border border-[#DCE6F1] rounded-lg text-xs font-medium text-[#172B4D] shadow-sm transition-colors"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Refresh
              </button>
              {overview?.is_training ? (
                <button
                  onClick={handleStopTraining}
                  className="flex items-center gap-2 px-3 py-1.5 bg-rose-600 hover:bg-rose-700 text-white rounded-lg text-xs font-semibold shadow-sm transition-colors"
                >
                  <Square className="w-3.5 h-3.5" />
                  Stop Training
                </button>
              ) : (
                <button
                  onClick={handleStartTraining}
                  disabled={loading}
                  className="flex items-center gap-2 px-3 py-1.5 bg-[#2563EB] hover:bg-[#1D4ED8] text-white rounded-lg text-xs font-semibold shadow-sm transition-colors"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  Launch Training
                </button>
              )}
            </div>
          </div>

          {/* Academic Simulation Banner */}
          <div className="bg-white border border-[#DCE6F1] rounded-xl p-3.5 flex items-start gap-3 shadow-sm">
            <Lock className="w-5 h-5 text-[#2563EB] shrink-0 mt-0.5" />
            <div className="text-xs space-y-1">
              <div className="font-semibold text-[#163B70] uppercase tracking-wider font-mono">
                Cross-Silo Privacy Architecture (Simulation Environment)
              </div>
              <p className="text-slate-600 leading-relaxed">
                Organizations A, B, and C run isolated local PyTorch neural networks over separate data partitions.
                Only model gradient weights are exchanged through the Flower federated aggregator; raw email contents, URLs, and personal threat datasets are permanently kept local.
              </p>
            </div>
          </div>

          {actionMessage && (
            <div className="bg-blue-50 border border-blue-200 rounded-lg p-3 text-xs text-blue-900 flex items-center justify-between">
              <span>{actionMessage}</span>
              <button onClick={() => setActionMessage(null)} className="text-slate-400 hover:text-slate-700">
                ✕
              </button>
            </div>
          )}

          {/* Stat Cards */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardContent className="p-4 flex items-center justify-between">
                <div>
                  <p className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">Total FL Jobs</p>
                  <p className="text-2xl font-bold text-[#163B70] mt-1">{overview?.total_jobs || 0}</p>
                  <p className="text-[10px] text-[#2563EB] mt-0.5">{overview?.completed_jobs || 0} completed</p>
                </div>
                <div className="w-10 h-10 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] flex items-center justify-center text-[#2563EB]">
                  <Layers className="w-5 h-5" />
                </div>
              </CardContent>
            </Card>

            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardContent className="p-4 flex items-center justify-between">
                <div>
                  <p className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">Active Clients</p>
                  <p className="text-2xl font-bold text-emerald-600 mt-1">3 / 3</p>
                  <p className="text-[10px] text-slate-500 mt-0.5">Org A, Org B, Org C</p>
                </div>
                <div className="w-10 h-10 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] flex items-center justify-center text-emerald-600">
                  <Building2 className="w-5 h-5" />
                </div>
              </CardContent>
            </Card>

            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardContent className="p-4 flex items-center justify-between">
                <div>
                  <p className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">Global Rounds</p>
                  <p className="text-2xl font-bold text-[#2563EB] mt-1">{overview?.total_rounds || 0}</p>
                  <p className="text-[10px] text-slate-500 mt-0.5">Aggregated in DB</p>
                </div>
                <div className="w-10 h-10 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] flex items-center justify-center text-[#2563EB]">
                  <Activity className="w-5 h-5" />
                </div>
              </CardContent>
            </Card>

            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardContent className="p-4 flex items-center justify-between">
                <div>
                  <p className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">Deployed Model</p>
                  <p className="text-sm font-bold text-[#163B70] mt-1 truncate max-w-[120px]">
                    {overview?.deployed_model?.version || 'None'}
                  </p>
                  <p className="text-[10px] text-emerald-600 mt-0.5">
                    {overview?.deployed_model?.accuracy ? `Acc: ${(overview.deployed_model.accuracy * 100).toFixed(1)}%` : 'No active model'}
                  </p>
                </div>
                <div className="w-10 h-10 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] flex items-center justify-center text-purple-600">
                  <Cpu className="w-5 h-5" />
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Three Participating Organisations */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {[
              {
                name: 'Organisation A (Banking & Finance)',
                code: 'org_a',
                color: 'border-[#DCE6F1] bg-white shadow-sm',
                badge: 'blue',
                desc: 'Specialized in wire fraud, banking impersonation, and high-urgency credential harvest attacks.',
              },
              {
                name: 'Organisation B (Healthcare Network)',
                code: 'org_b',
                color: 'border-[#DCE6F1] bg-white shadow-sm',
                badge: 'emerald',
                desc: 'Focus on medical invoice phishing, provider portals, and ransomware delivery lures.',
              },
              {
                name: 'Organisation C (Tech & E-Commerce)',
                code: 'org_c',
                color: 'border-[#DCE6F1] bg-white shadow-sm',
                badge: 'purple',
                desc: 'Monitors cloud credential spoofing, OAuth abuse, and zero-day malicious domains.',
              },
            ].map((org, i) => (
              <Card key={org.code} className={`${org.color} border transition-all hover:border-[#2563EB]`}>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between">
                    <CardTitle className="text-sm font-semibold text-[#163B70] flex items-center gap-2">
                      <Building2 className="w-4 h-4 text-[#2563EB]" />
                      {org.name}
                    </CardTitle>
                    <Badge variant="info" className="text-[10px] uppercase font-mono">
                      ONLINE
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent className="space-y-3 text-xs">
                  <p className="text-slate-500 text-[11px] leading-relaxed">{org.desc}</p>
                  <div className="grid grid-cols-2 gap-2 pt-2 border-t border-[#DCE6F1]">
                    <div>
                      <span className="text-[10px] text-slate-500 block">Isolated Data</span>
                      <span className="font-mono text-[#172B4D] font-semibold">Local Storage Only</span>
                    </div>
                    <div>
                      <span className="text-[10px] text-slate-500 block">Training Engine</span>
                      <span className="font-mono text-[#2563EB] font-semibold">PyTorch PhishingNet</span>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>

          {/* Training Control & Hyperparameter Form */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <Card className="bg-white border border-[#DCE6F1] shadow-sm lg:col-span-1">
              <CardHeader className="pb-3 border-b border-[#DCE6F1]">
                <CardTitle className="text-sm font-semibold text-[#163B70] flex items-center gap-2">
                  <Sliders className="w-4 h-4 text-[#2563EB]" />
                  FL Hyperparameters & Strategy
                </CardTitle>
              </CardHeader>
              <CardContent className="p-4 space-y-3.5 text-xs">
                <div>
                  <label className="text-[11px] font-medium text-slate-500 block mb-1">Aggregation Strategy</label>
                  <select
                    value={config.strategy}
                    onChange={(e) => setConfig({ ...config, strategy: e.target.value as any })}
                    className="w-full bg-white border border-[#DCE6F1] rounded-lg px-3 py-1.5 text-[#172B4D] focus:outline-none focus:border-[#2563EB]"
                  >
                    <option value="fedavg">FedAvg (Federated Averaging)</option>
                    <option value="fedprox">FedProx (Proximal Term Regularization)</option>
                  </select>
                </div>

                {config.strategy === 'fedprox' && (
                  <div>
                    <label className="text-[11px] font-medium text-slate-500 block mb-1">
                      FedProx μ (Proximal Weight: {config.proximal_mu})
                    </label>
                    <input
                      type="range"
                      min="0.01"
                      max="1.0"
                      step="0.01"
                      value={config.proximal_mu}
                      onChange={(e) => setConfig({ ...config, proximal_mu: parseFloat(e.target.value) })}
                      className="w-full accent-blue-600"
                    />
                  </div>
                )}

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-[11px] font-medium text-slate-500 block mb-1">Rounds</label>
                    <input
                      type="number"
                      min="1"
                      max="50"
                      value={config.num_rounds}
                      onChange={(e) => setConfig({ ...config, num_rounds: parseInt(e.target.value) || 1 })}
                      className="w-full bg-white border border-[#DCE6F1] rounded-lg px-2.5 py-1 text-[#172B4D] focus:outline-none focus:border-[#2563EB]"
                    />
                  </div>
                  <div>
                    <label className="text-[11px] font-medium text-slate-500 block mb-1">Epochs / Round</label>
                    <input
                      type="number"
                      min="1"
                      max="10"
                      value={config.epochs_per_round}
                      onChange={(e) => setConfig({ ...config, epochs_per_round: parseInt(e.target.value) || 1 })}
                      className="w-full bg-white border border-[#DCE6F1] rounded-lg px-2.5 py-1 text-[#172B4D] focus:outline-none focus:border-[#2563EB]"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-[11px] font-medium text-slate-500 block mb-1">Learning Rate</label>
                    <input
                      type="number"
                      step="0.0005"
                      value={config.learning_rate}
                      onChange={(e) => setConfig({ ...config, learning_rate: parseFloat(e.target.value) || 0.001 })}
                      className="w-full bg-white border border-[#DCE6F1] rounded-lg px-2.5 py-1 text-[#172B4D] focus:outline-none focus:border-[#2563EB]"
                    />
                  </div>
                  <div>
                    <label className="text-[11px] font-medium text-slate-500 block mb-1">Batch Size</label>
                    <input
                      type="number"
                      value={config.batch_size}
                      onChange={(e) => setConfig({ ...config, batch_size: parseInt(e.target.value) || 32 })}
                      className="w-full bg-white border border-[#DCE6F1] rounded-lg px-2.5 py-1 text-[#172B4D] focus:outline-none focus:border-[#2563EB]"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-[11px] font-medium text-slate-500 block mb-1">Partition Type</label>
                    <select
                      value={config.partition_method}
                      onChange={(e) => setConfig({ ...config, partition_method: e.target.value as any })}
                      className="w-full bg-white border border-[#DCE6F1] rounded-lg px-2.5 py-1 text-[#172B4D] focus:outline-none focus:border-[#2563EB] text-xs"
                    >
                      <option value="iid">IID (Balanced)</option>
                      <option value="non_iid">Non-IID (Skewed)</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[11px] font-medium text-slate-500 block mb-1">Data Source</label>
                    <select
                      value={config.data_type}
                      onChange={(e) => setConfig({ ...config, data_type: e.target.value as any })}
                      className="w-full bg-white border border-[#DCE6F1] rounded-lg px-2.5 py-1 text-[#172B4D] focus:outline-none focus:border-[#2563EB] text-xs"
                    >
                      <option value="email">Email Phishing</option>
                      <option value="url">Malicious URL</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label className="text-[11px] font-medium text-slate-500 block mb-1">
                    Differential Norm Clipping: {config.max_norm}
                  </label>
                  <input
                    type="range"
                    min="1.0"
                    max="50.0"
                    step="1.0"
                    value={config.max_norm}
                    onChange={(e) => setConfig({ ...config, max_norm: parseFloat(e.target.value) })}
                    className="w-full accent-blue-600"
                  />
                </div>

                <div className="pt-2 flex flex-col gap-2">
                  <button
                    onClick={handlePartition}
                    disabled={loading}
                    className="w-full py-2 bg-[#F4F8FF] hover:bg-blue-100/50 border border-[#DCE6F1] rounded-lg text-xs font-semibold text-[#163B70] transition-colors flex items-center justify-center gap-2"
                  >
                    <Database className="w-3.5 h-3.5 text-[#2563EB]" />
                    Partition Local Datasets
                  </button>
                  <button
                    onClick={handleStartTraining}
                    disabled={loading || overview?.is_training}
                    className="w-full py-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white rounded-lg text-xs font-bold transition-colors flex items-center justify-center gap-2 shadow-sm disabled:opacity-50"
                  >
                    <Play className="w-3.5 h-3.5 fill-current" />
                    Start Federated Training
                  </button>
                </div>
              </CardContent>
            </Card>

            {/* Performance Visualizations */}
            <div className="lg:col-span-2 space-y-4">
              <Card className="bg-white border border-[#DCE6F1] shadow-sm">
                <CardHeader className="pb-2 flex flex-row items-center justify-between border-b border-[#DCE6F1]">
                  <CardTitle className="text-sm font-semibold text-[#163B70] flex items-center gap-2">
                    <BarChart3 className="w-4 h-4 text-[#2563EB]" />
                    Global Convergence Curves (Loss & Accuracy)
                  </CardTitle>
                  {jobs.length > 0 && (
                    <select
                      value={selectedJobId || ''}
                      onChange={(e) => setSelectedJobId(e.target.value)}
                      className="bg-white border border-[#DCE6F1] rounded px-2 py-1 text-xs text-[#172B4D] focus:outline-none"
                    >
                      {jobs.map((j) => (
                        <option key={j.id} value={j.id}>
                          Job {j.id.slice(0, 8)} ({j.strategy.toUpperCase()} - {j.status})
                        </option>
                      ))}
                    </select>
                  )}
                </CardHeader>
                <CardContent className="p-4">
                  {rounds.length === 0 ? (
                    <div className="h-60 flex flex-col items-center justify-center text-slate-400 text-xs">
                      <Activity className="w-8 h-8 mb-2 opacity-40 text-[#2563EB] animate-pulse" />
                      No rounds recorded yet. Launch a training job to observe federated aggregation.
                    </div>
                  ) : (
                    <div className="h-64">
                      <ResponsiveContainer width="100%" height="100%">
                        <LineChart data={rounds}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                          <XAxis dataKey="round_number" stroke="#94a3b8" tick={{ fontSize: 11 }} />
                          <YAxis stroke="#94a3b8" domain={[0, 1]} tick={{ fontSize: 11 }} />
                          <Tooltip
                            contentStyle={{
                              backgroundColor: '#ffffff',
                              borderColor: '#DCE6F1',
                              borderRadius: '8px',
                              color: '#172B4D',
                              fontSize: '12px',
                              boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1)',
                            }}
                          />
                          <Legend wrapperStyle={{ fontSize: '11px' }} />
                          <Line
                            type="monotone"
                            dataKey="train_loss"
                            name="Train Loss"
                            stroke="#ef4444"
                            strokeWidth={2}
                            dot={{ r: 3 }}
                          />
                          <Line
                            type="monotone"
                            dataKey="val_loss"
                            name="Val Loss"
                            stroke="#f59e0b"
                            strokeWidth={2}
                            dot={{ r: 3 }}
                          />
                          <Line
                            type="monotone"
                            dataKey="val_accuracy"
                            name="Global Accuracy"
                            stroke="#2563EB"
                            strokeWidth={2.5}
                            dot={{ r: 4 }}
                          />
                          <Line
                            type="monotone"
                            dataKey="f1_score"
                            name="F1 Score"
                            stroke="#10b981"
                            strokeWidth={2}
                            dot={{ r: 3 }}
                          />
                        </LineChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Per-Client Performance Comparison */}
              <Card className="bg-white border border-[#DCE6F1] shadow-sm">
                <CardHeader className="pb-2 border-b border-[#DCE6F1]">
                  <CardTitle className="text-sm font-semibold text-[#163B70] flex items-center gap-2">
                    <Building2 className="w-4 h-4 text-emerald-600" />
                    Local Organisation Accuracy Trajectory
                  </CardTitle>
                </CardHeader>
                <CardContent className="p-4">
                  {clientChartData.length === 0 ? (
                    <div className="h-48 flex items-center justify-center text-slate-400 text-xs">
                      Per-client metrics will populate as training rounds execute.
                    </div>
                  ) : (
                    <div className="h-52">
                      <ResponsiveContainer width="100%" height="100%">
                        <LineChart data={clientChartData}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                          <XAxis dataKey="round" stroke="#94a3b8" tick={{ fontSize: 11 }} />
                          <YAxis stroke="#94a3b8" domain={[0, 1]} tick={{ fontSize: 11 }} />
                          <Tooltip
                            contentStyle={{
                              backgroundColor: '#ffffff',
                              borderColor: '#DCE6F1',
                              borderRadius: '8px',
                              color: '#172B4D',
                              fontSize: '12px',
                              boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1)',
                            }}
                          />
                          <Legend wrapperStyle={{ fontSize: '11px' }} />
                          <Line
                            type="monotone"
                            dataKey="ORG-A_acc"
                            name="Org A (Bank)"
                            stroke="#2563EB"
                            strokeWidth={2}
                          />
                          <Line
                            type="monotone"
                            dataKey="ORG-B_acc"
                            name="Org B (Hospital)"
                            stroke="#10b981"
                            strokeWidth={2}
                          />
                          <Line
                            type="monotone"
                            dataKey="ORG-C_acc"
                            name="Org C (Tech)"
                            stroke="#8b5cf6"
                            strokeWidth={2}
                          />
                        </LineChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          </div>

          {/* Strategy Comparison: FedAvg vs FedProx */}
          {comparison && (comparison.fedavg || comparison.fedprox) && (
            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardHeader className="pb-3 border-b border-[#DCE6F1]">
                <CardTitle className="text-sm font-semibold text-[#163B70] flex items-center gap-2">
                  <Zap className="w-4 h-4 text-amber-500" />
                  Empirical Strategy Comparison: FedAvg vs FedProx
                </CardTitle>
              </CardHeader>
              <CardContent className="p-4">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="bg-[#F4F8FF] p-3.5 rounded-lg border border-[#DCE6F1]">
                    <div className="flex items-center justify-between mb-2">
                      <span className="font-semibold text-[#163B70] text-sm">FedAvg (Vanilla Aggregation)</span>
                      <Badge variant="info">
                        {comparison.fedavg ? `${((comparison.fedavg.final_accuracy || 0) * 100).toFixed(1)}% Acc` : 'Pending'}
                      </Badge>
                    </div>
                    <p className="text-slate-500 text-xs mb-3">
                      Standard parameter averaging weighted by client sample sizes. Highly effective under IID data distributions.
                    </p>
                    <div className="text-xs space-y-1 font-mono text-slate-700">
                      <div>Rounds: {comparison.fedavg?.num_rounds || 0}</div>
                      <div>Final F1: {comparison.fedavg?.final_f1_score ? (comparison.fedavg.final_f1_score * 100).toFixed(1) + '%' : 'N/A'}</div>
                      <div>Total Overhead: {comparison.fedavg ? `${((comparison.fedavg.total_bytes_communicated || 0) / 1024).toFixed(1)} KB` : 'N/A'}</div>
                    </div>
                  </div>

                  <div className="bg-[#F4F8FF] p-3.5 rounded-lg border border-[#DCE6F1]">
                    <div className="flex items-center justify-between mb-2">
                      <span className="font-semibold text-purple-700 text-sm">FedProx (Proximal Regularization)</span>
                      <Badge variant="warning">
                        {comparison.fedprox ? `${((comparison.fedprox.final_accuracy || 0) * 100).toFixed(1)}% Acc` : 'Pending'}
                      </Badge>
                    </div>
                    <p className="text-slate-500 text-xs mb-3">
                      Applies proximal loss term (μ/2)||w - w_t||² to restrain client drift in non-IID and heterogeneous threat environments.
                    </p>
                    <div className="text-xs space-y-1 font-mono text-slate-700">
                      <div>Rounds: {comparison.fedprox?.num_rounds || 0}</div>
                      <div>Final F1: {comparison.fedprox?.final_f1_score ? (comparison.fedprox.final_f1_score * 100).toFixed(1) + '%' : 'N/A'}</div>
                      <div>Total Overhead: {comparison.fedprox ? `${((comparison.fedprox.total_bytes_communicated || 0) / 1024).toFixed(1)} KB` : 'N/A'}</div>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}

          {/* Communication Overhead Chart */}
          {overhead.length > 0 && (
            <Card className="bg-white border border-[#DCE6F1] shadow-sm">
              <CardHeader className="pb-2 border-b border-[#DCE6F1]">
                <CardTitle className="text-sm font-semibold text-[#163B70] flex items-center gap-2">
                  <HardDrive className="w-4 h-4 text-[#2563EB]" />
                  Communication Overhead (Kilobytes Transferred per Round)
                </CardTitle>
              </CardHeader>
              <CardContent className="p-4">
                <div className="h-44">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={overhead}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                      <XAxis dataKey="round_number" stroke="#94a3b8" tick={{ fontSize: 11 }} />
                      <YAxis stroke="#94a3b8" tick={{ fontSize: 11 }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#ffffff',
                          borderColor: '#DCE6F1',
                          borderRadius: '8px',
                          color: '#172B4D',
                          fontSize: '12px',
                          boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1)',
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey="cumulative_kb"
                        name="Cumulative (KB)"
                        stroke="#2563EB"
                        fill="#2563EB"
                        fillOpacity={0.15}
                      />
                      <Area
                        type="monotone"
                        dataKey="bytes_this_round_kb"
                        name="Round (KB)"
                        stroke="#8b5cf6"
                        fill="#8b5cf6"
                        fillOpacity={0.15}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </CardContent>
            </Card>
          )}

          {/* Model Deployment & Artifact Management */}
          <Card className="bg-white border border-[#DCE6F1] shadow-sm">
            <CardHeader className="pb-3 border-b border-[#DCE6F1]">
              <CardTitle className="text-sm font-semibold text-[#163B70] flex items-center gap-2">
                <Cpu className="w-4 h-4 text-purple-600" />
                Federated Global Model Registry
              </CardTitle>
            </CardHeader>
            <CardContent className="p-0 overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-[#F4F8FF] text-slate-500 uppercase font-mono text-[10px] border-b border-[#DCE6F1]">
                  <tr>
                    <th className="px-4 py-2.5">Model Version</th>
                    <th className="px-4 py-2.5">Strategy</th>
                    <th className="px-4 py-2.5">Val Accuracy</th>
                    <th className="px-4 py-2.5">F1 Score</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#DCE6F1]">
                  {models.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
                        No federated models saved yet.
                      </td>
                    </tr>
                  ) : (
                    models.map((m) => (
                      <tr key={m.id} className="hover:bg-slate-50 transition-colors">
                        <td className="px-4 py-3 font-mono text-[#2563EB] font-medium">{m.version}</td>
                        <td className="px-4 py-3 uppercase font-mono">{m.strategy}</td>
                        <td className="px-4 py-3 font-mono">
                          {m.accuracy ? `${(m.accuracy * 100).toFixed(2)}%` : '—'}
                        </td>
                        <td className="px-4 py-3 font-mono">
                          {m.f1_score ? `${(m.f1_score * 100).toFixed(2)}%` : '—'}
                        </td>
                        <td className="px-4 py-3">
                          {m.is_deployed ? (
                            <Badge variant="info" className="text-[10px]">
                              ACTIVE GATEWAY
                            </Badge>
                          ) : (
                            <Badge variant="muted" className="text-[10px]">
                              STANDBY
                            </Badge>
                          )}
                        </td>
                        <td className="px-4 py-3 text-right">
                          {m.is_deployed ? (
                            <button
                              onClick={() => handleRollback(m.id)}
                              className="px-2.5 py-1 bg-amber-50 hover:bg-amber-100 text-amber-700 rounded border border-amber-200 text-[11px] font-medium transition-colors"
                            >
                              Rollback
                            </button>
                          ) : (
                            <button
                              onClick={() => handleDeploy(m.id)}
                              className="px-2.5 py-1 bg-blue-50 hover:bg-blue-100 text-[#2563EB] rounded border border-blue-200 text-[11px] font-medium transition-colors"
                            >
                              Deploy Model
                            </button>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </CardContent>
          </Card>

          {/* Privacy & Security Audit Log */}
          <Card className="bg-white border border-[#DCE6F1] shadow-sm">
            <CardHeader className="pb-3 border-b border-[#DCE6F1]">
              <CardTitle className="text-sm font-semibold text-[#163B70] flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-600" />
                Security Controls & Parameter Audit
              </CardTitle>
            </CardHeader>
            <CardContent className="p-4 space-y-3">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="bg-[#F4F8FF] p-3 rounded-lg border border-[#DCE6F1]">
                  <div className="flex items-center gap-2 text-emerald-600 font-semibold text-xs mb-1">
                    <CheckCircle2 className="w-4 h-4" />
                    Parameter Shape Checks
                  </div>
                  <p className="text-slate-500 text-[11px]">
                    Validates tensor dimensions across all client updates to prevent architectural injection attacks.
                  </p>
                </div>
                <div className="bg-[#F4F8FF] p-3 rounded-lg border border-[#DCE6F1]">
                  <div className="flex items-center gap-2 text-emerald-600 font-semibold text-xs mb-1">
                    <CheckCircle2 className="w-4 h-4" />
                    NaN & Infinity Rejection
                  </div>
                  <p className="text-slate-500 text-[11px]">
                    Discards corrupt gradient tensors immediately before aggregation to prevent numerical instability.
                  </p>
                </div>
                <div className="bg-[#F4F8FF] p-3 rounded-lg border border-[#DCE6F1]">
                  <div className="flex items-center gap-2 text-[#2563EB] font-semibold text-xs mb-1">
                    <CheckCircle2 className="w-4 h-4" />
                    Differential Norm Clipping
                  </div>
                  <p className="text-slate-500 text-[11px]">
                    Clips maximum weight update norms to bound client influence and prevent Byzantine poisoning.
                  </p>
                </div>
              </div>

              {securityEvents.length > 0 && (
                <div className="pt-2">
                  <p className="text-[11px] font-semibold text-slate-500 uppercase mb-2">Recent Security Events</p>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto">
                    {securityEvents.map((ev) => (
                      <div
                        key={ev.id}
                        className="bg-[#F4F8FF] p-2 rounded border border-[#DCE6F1] text-xs flex items-center justify-between"
                      >
                        <div className="flex items-center gap-2">
                          <AlertCircle className="w-3.5 h-3.5 text-amber-500" />
                          <span className="font-mono text-[#2563EB] font-medium">{ev.event_type}</span>
                          <span className="text-slate-600 text-[11px]">
                            {ev.org_name ? `(${ev.org_name})` : ''} - {ev.details}
                          </span>
                        </div>
                        <span className="text-[10px] text-slate-400 font-mono">
                          Round {ev.round_number || 'N/A'}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </main>
      </div>
    </div>
  );
};
