import React, { useState, useEffect } from 'react';
import {
  Cpu,
  BarChart2,
  RefreshCw,
  Play,
  Upload,
  CheckCircle,
  AlertTriangle,
  Zap,
  Clock,
  Layers,
  Database,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  Legend,
} from 'recharts';
import { TopNav } from '../../components/layout/TopNav';
import { Sidebar } from '../../components/layout/Sidebar';
import { ConfusionMatrixCard } from '../../components/detection/ConfusionMatrixCard';
import { Button } from '../../components/ui/Button';
import { detectionApi } from '../../api/detection';
import { ModelDetail, ModelMetrics } from '../../types/detection';

export const ModelPerformancePage: React.FC = () => {
  const [models, setModels] = useState<ModelDetail[]>([]);
  const [selectedModel, setSelectedModel] = useState<ModelDetail | null>(null);
  const [comparisonMetrics, setComparisonMetrics] = useState<any>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [isTraining, setIsTraining] = useState(false);
  const [trainMessage, setTrainMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Training form state
  const [trainModelType, setTrainModelType] = useState('email_phishing');
  const [trainAlgorithm, setTrainAlgorithm] = useState('logistic_regression');

  // Dataset upload state
  const [datasetFile, setDatasetFile] = useState<File | null>(null);
  const [datasetName, setDatasetName] = useState('');
  const [datasetType, setDatasetType] = useState('email');
  const [datasetStatus, setDatasetStatus] = useState<string | null>(null);

  const fetchModelsAndMetrics = async () => {
    try {
      setIsLoading(true);
      const [modelList, metricsData] = await Promise.all([
        detectionApi.getModels(),
        detectionApi.getModelMetrics(),
      ]);
      setModels(modelList);
      setComparisonMetrics(metricsData);
      if (modelList.length > 0 && !selectedModel) {
        setSelectedModel(modelList[0]);
      }
    } catch (err: any) {
      console.error('Failed to load models or metrics', err);
      setError('Could not load models. Please ensure backend is running.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchModelsAndMetrics();
  }, []);

  const handleTrain = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsTraining(true);
    setError(null);
    setTrainMessage(null);

    try {
      const res = await detectionApi.trainModel(trainModelType, trainAlgorithm);
      setTrainMessage(res.message);
      await fetchModelsAndMetrics();
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Training failed. Please check logs.');
    } finally {
      setIsTraining(false);
    }
  };

  const handleImportDataset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!datasetFile || !datasetName) {
      setError('Please provide a CSV dataset file and dataset name.');
      return;
    }
    setError(null);
    setDatasetStatus('Importing and validating dataset...');

    try {
      const res = await detectionApi.importDataset(datasetFile, datasetType, datasetName);
      setDatasetStatus(`Successfully imported '${res.dataset_name}' (${res.total_samples} samples: ${res.benign_samples} benign, ${res.malicious_samples} malicious).`);
      setDatasetFile(null);
      setDatasetName('');
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to import dataset.');
      setDatasetStatus(null);
    }
  };

  // Build comparison chart data
  const comparisonData = comparisonMetrics
    ? [
        {
          metric: 'Accuracy',
          'Logistic Regression': Number(
            (
              (trainModelType === 'email_phishing'
                ? comparisonMetrics.email_models?.logistic_regression?.accuracy
                : comparisonMetrics.url_models?.logistic_regression?.accuracy) * 100
            ).toFixed(1)
          ),
          'Random Forest': Number(
            (
              (trainModelType === 'email_phishing'
                ? comparisonMetrics.email_models?.random_forest?.accuracy
                : comparisonMetrics.url_models?.random_forest?.accuracy) * 100
            ).toFixed(1)
          ),
        },
        {
          metric: 'Precision',
          'Logistic Regression': Number(
            (
              (trainModelType === 'email_phishing'
                ? comparisonMetrics.email_models?.logistic_regression?.precision
                : comparisonMetrics.url_models?.logistic_regression?.precision) * 100
            ).toFixed(1)
          ),
          'Random Forest': Number(
            (
              (trainModelType === 'email_phishing'
                ? comparisonMetrics.email_models?.random_forest?.precision
                : comparisonMetrics.url_models?.random_forest?.precision) * 100
            ).toFixed(1)
          ),
        },
        {
          metric: 'Recall',
          'Logistic Regression': Number(
            (
              (trainModelType === 'email_phishing'
                ? comparisonMetrics.email_models?.logistic_regression?.recall
                : comparisonMetrics.url_models?.logistic_regression?.recall) * 100
            ).toFixed(1)
          ),
          'Random Forest': Number(
            (
              (trainModelType === 'email_phishing'
                ? comparisonMetrics.email_models?.random_forest?.recall
                : comparisonMetrics.url_models?.random_forest?.recall) * 100
            ).toFixed(1)
          ),
        },
        {
          metric: 'F1-Score',
          'Logistic Regression': Number(
            (
              (trainModelType === 'email_phishing'
                ? comparisonMetrics.email_models?.logistic_regression?.f1_score
                : comparisonMetrics.url_models?.logistic_regression?.f1_score) * 100
            ).toFixed(1)
          ),
          'Random Forest': Number(
            (
              (trainModelType === 'email_phishing'
                ? comparisonMetrics.email_models?.random_forest?.f1_score
                : comparisonMetrics.url_models?.random_forest?.f1_score) * 100
            ).toFixed(1)
          ),
        },
      ]
    : [];

  return (
    <div className="flex min-h-screen bg-[#F4F8FF] text-[#172B4D]">
      <Sidebar />
      <div className="flex-1 flex flex-col min-w-0">
        <TopNav title="Model Performance & Training" subtitle="Metrics, Confusion Matrices, and Retraining" />
        <main className="flex-1 p-6 md:p-8 space-y-6 overflow-y-auto">
          {/* Header */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#DCE6F1] pb-6">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB]">
                <Cpu className="w-6 h-6" />
              </div>
              <div>
                <h1 className="text-2xl font-bold font-mono tracking-tight text-[#163B70]">
                  Model Performance & Evaluation Hub
                </h1>
                <p className="text-sm text-[#64748B]">
                  Real evaluation metrics, side-by-side algorithm comparison, and active training pipelines
                </p>
              </div>
            </div>

            <button
              onClick={fetchModelsAndMetrics}
              disabled={isLoading}
              className="px-3 py-1.5 rounded-lg text-xs font-mono bg-white hover:bg-[#F4F8FF] border border-[#DCE6F1] text-[#163B70] flex items-center gap-1.5 transition-colors cursor-pointer font-semibold shadow-sm"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} /> Refresh Models
            </button>
          </div>

          {/* Feedback messages */}
          {error && (
            <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm flex items-center gap-3 font-mono shadow-sm">
              <AlertTriangle className="w-5 h-5 text-red-600 shrink-0" />
              <span>{error}</span>
            </div>
          )}
          {trainMessage && (
            <div className="p-4 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-sm flex items-center gap-3 font-mono shadow-sm">
              <CheckCircle className="w-5 h-5 text-emerald-600 shrink-0" />
              <span>{trainMessage}</span>
            </div>
          )}

          {/* Top Section: Models Grid & Trigger */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Left: Model List */}
            <div className="lg:col-span-7 space-y-3">
              <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2">
                <Layers className="w-4 h-4 text-[#2563EB]" /> Deployed Detection Models
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {models.map((m) => {
                  const isSelected = selectedModel?.id === m.id;
                  return (
                    <div
                      key={m.id}
                      onClick={() => setSelectedModel(m)}
                      className={`p-4 rounded-xl border cursor-pointer transition-all ${
                        isSelected
                          ? 'bg-white border-[#2563EB] shadow-md ring-1 ring-[#2563EB]'
                          : 'bg-white border-[#DCE6F1] hover:border-[#BFDBFE] shadow-sm'
                      }`}
                    >
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-xs font-mono font-bold text-[#163B70] truncate max-w-[170px]" title={m.model_name}>
                          {m.model_name}
                        </span>
                        <span
                          className={`text-[10px] font-mono px-2 py-0.5 rounded uppercase font-semibold ${
                            m.is_active
                              ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                              : 'bg-slate-100 text-[#64748B] border border-[#DCE6F1]'
                          }`}
                        >
                          {m.is_active ? 'Active' : 'Standby'}
                        </span>
                      </div>
                      <div className="space-y-1 text-[11px] font-mono text-[#64748B]">
                        <div className="flex justify-between">
                          <span>Type:</span>
                          <span className="text-[#172B4D]">{m.model_type}</span>
                        </div>
                        <div className="flex justify-between">
                          <span>Algorithm:</span>
                          <span className="text-[#2563EB] font-semibold">{m.algorithm}</span>
                        </div>
                        <div className="flex justify-between">
                          <span>Version:</span>
                          <span className="text-[#172B4D]">v{m.version}</span>
                        </div>
                        {m.metrics && (
                          <div className="flex justify-between pt-1 border-t border-[#DCE6F1] text-emerald-700 font-bold">
                            <span>Accuracy:</span>
                            <span>{(m.metrics.accuracy * 100).toFixed(1)}%</span>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Right: Trigger Training Form */}
            <div className="lg:col-span-5 bg-white border border-[#DCE6F1] rounded-2xl p-5 shadow-sm space-y-4">
              <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2">
                <Play className="w-4 h-4 text-[#2563EB]" /> Retrain Classification Model
              </h3>
              <form onSubmit={handleTrain} className="space-y-3 font-mono text-xs">
                <div>
                  <label className="block text-[#163B70] font-semibold mb-1">Target Engine</label>
                  <select
                    value={trainModelType}
                    onChange={(e) => setTrainModelType(e.target.value)}
                    className="w-full px-3 py-2 bg-white border border-[#DCE6F1] rounded-lg text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                  >
                    <option value="email_phishing">Email Phishing Detection</option>
                    <option value="url_detection">Malicious URL & Domain Detection</option>
                  </select>
                </div>

                <div>
                  <label className="block text-[#163B70] font-semibold mb-1">ML Algorithm</label>
                  <select
                    value={trainAlgorithm}
                    onChange={(e) => setTrainAlgorithm(e.target.value)}
                    className="w-full px-3 py-2 bg-white border border-[#DCE6F1] rounded-lg text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                  >
                    <option value="logistic_regression">Logistic Regression (L2 Regularized)</option>
                    <option value="random_forest">Random Forest Classifier (Ensemble)</option>
                  </select>
                </div>

                <div className="p-3 bg-[#F4F8FF] rounded-lg border border-[#DCE6F1] text-[11px] text-[#64748B] space-y-1">
                  <p className="text-[#2563EB] font-bold">Validation Safeguards:</p>
                  <p>• Stratified 70/15/15 train, validation, holdout split.</p>
                  <p>• Vectorizers fitted strictly on train data to eliminate data leakage.</p>
                </div>

                <Button
                  type="submit"
                  disabled={isTraining}
                  className="w-full py-2.5 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-bold rounded-xl flex items-center justify-center gap-2 cursor-pointer shadow-sm"
                >
                  {isTraining ? (
                    <>
                      <RefreshCw className="w-4 h-4 animate-spin" /> Training Model...
                    </>
                  ) : (
                    <>
                      <Play className="w-4 h-4" /> Start Model Training
                    </>
                  )}
                </Button>
              </form>
            </div>
          </div>

          {/* Selected Model Performance Cards */}
          {selectedModel?.metrics && (
            <div className="space-y-4">
              <div className="flex items-center justify-between border-b border-[#DCE6F1] pb-2">
                <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2">
                  <BarChart2 className="w-4 h-4 text-[#2563EB]" /> Evaluation Metrics for {selectedModel.model_name}
                </h3>
                <span className="text-xs font-mono text-[#64748B]">
                  Dataset: {selectedModel.dataset_name} ({selectedModel.metrics.dataset_split?.total_samples || 0} samples)
                </span>
              </div>

              {/* 4 Primary KPI Cards */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 font-mono">
                <div className="bg-white border border-emerald-200 rounded-xl p-4 shadow-sm">
                  <span className="text-xs text-[#64748B] uppercase tracking-wider block font-semibold">Accuracy</span>
                  <div className="text-3xl font-bold text-emerald-700 mt-1">
                    {(selectedModel.metrics.accuracy * 100).toFixed(1)}%
                  </div>
                  <span className="text-[10px] text-[#64748B] mt-1 block">Overall correctness</span>
                </div>

                <div className="bg-white border border-[#BFDBFE] rounded-xl p-4 shadow-sm">
                  <span className="text-xs text-[#64748B] uppercase tracking-wider block font-semibold">Precision</span>
                  <div className="text-3xl font-bold text-[#2563EB] mt-1">
                    {(selectedModel.metrics.precision * 100).toFixed(1)}%
                  </div>
                  <span className="text-[10px] text-[#64748B] mt-1 block">Low false alarms</span>
                </div>

                <div className="bg-white border border-amber-200 rounded-xl p-4 shadow-sm">
                  <span className="text-xs text-[#64748B] uppercase tracking-wider block font-semibold">Recall</span>
                  <div className="text-3xl font-bold text-amber-800 mt-1">
                    {(selectedModel.metrics.recall * 100).toFixed(1)}%
                  </div>
                  <span className="text-[10px] text-[#64748B] mt-1 block">Threat catch rate</span>
                </div>

                <div className="bg-white border border-purple-200 rounded-xl p-4 shadow-sm">
                  <span className="text-xs text-[#64748B] uppercase tracking-wider block font-semibold">F1-Score</span>
                  <div className="text-3xl font-bold text-purple-700 mt-1">
                    {(selectedModel.metrics.f1_score * 100).toFixed(1)}%
                  </div>
                  <span className="text-[10px] text-[#64748B] mt-1 block">Harmonic balance</span>
                </div>
              </div>

              {/* Secondary Metrics & Confusion Matrix */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                {/* Confusion Matrix Card */}
                <div className="lg:col-span-6">
                  <ConfusionMatrixCard matrix={selectedModel.metrics.confusion_matrix} />
                </div>

                {/* Performance Speed & Rates */}
                <div className="lg:col-span-6 bg-white border border-[#DCE6F1] rounded-xl p-5 shadow-sm font-mono space-y-4">
                  <h4 className="text-sm font-semibold tracking-wider text-[#163B70] uppercase flex items-center gap-2 border-b border-[#DCE6F1] pb-2">
                    <Zap className="w-4 h-4 text-[#2563EB]" /> Latency & Error Rates
                  </h4>
                  <div className="grid grid-cols-2 gap-3 text-xs">
                    <div className="bg-[#F4F8FF] p-3 rounded-lg border border-[#DCE6F1]">
                      <span className="text-[#64748B] block text-[10px]">Avg Prediction Latency:</span>
                      <span className="text-lg font-bold text-[#163B70] mt-0.5 block">
                        {selectedModel.metrics.avg_prediction_latency_ms.toFixed(3)} ms
                      </span>
                      <span className="text-[10px] text-[#64748B]">per sample inference</span>
                    </div>

                    <div className="bg-[#F4F8FF] p-3 rounded-lg border border-[#DCE6F1]">
                      <span className="text-[#64748B] block text-[10px]">Train Duration:</span>
                      <span className="text-lg font-bold text-[#2563EB] mt-0.5 block">
                        {selectedModel.metrics.train_duration_seconds.toFixed(2)} s
                      </span>
                      <span className="text-[10px] text-[#64748B]">convergence time</span>
                    </div>

                    <div className="bg-[#F4F8FF] p-3 rounded-lg border border-[#DCE6F1]">
                      <span className="text-[#64748B] block text-[10px]">False Positive Rate:</span>
                      <span className="text-lg font-bold text-amber-800 mt-0.5 block">
                        {(selectedModel.metrics.false_positive_rate * 100).toFixed(2)}%
                      </span>
                      <span className="text-[10px] text-[#64748B]">Type I error rate</span>
                    </div>

                    <div className="bg-[#F4F8FF] p-3 rounded-lg border border-[#DCE6F1]">
                      <span className="text-[#64748B] block text-[10px]">False Negative Rate:</span>
                      <span className="text-lg font-bold text-red-700 mt-0.5 block">
                        {(selectedModel.metrics.false_negative_rate * 100).toFixed(2)}%
                      </span>
                      <span className="text-[10px] text-[#64748B]">Type II error rate</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Model Comparison Section: Logistic Regression vs Random Forest */}
          {comparisonData.length > 0 && (
            <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm space-y-4">
              <div className="flex items-center justify-between border-b border-[#DCE6F1] pb-3">
                <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2">
                  <BarChart2 className="w-4 h-4 text-[#2563EB]" /> Algorithm Benchmark: Logistic Regression vs Random Forest
                </h3>
                <span className="text-xs font-mono text-[#64748B]">
                  Target: <strong className="text-[#163B70] capitalize">{trainModelType.replace('_', ' ')}</strong>
                </span>
              </div>

              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={comparisonData} margin={{ top: 10, right: 30, left: 0, bottom: 5 }}>
                    <XAxis dataKey="metric" stroke="#94A3B8" tick={{ fill: '#64748B', fontSize: 11, fontFamily: 'monospace' }} />
                    <YAxis domain={[70, 100]} stroke="#94A3B8" tick={{ fill: '#64748B', fontSize: 11, fontFamily: 'monospace' }} unit="%" />
                    <Tooltip
                      content={({ active, payload, label }) => {
                        if (active && payload && payload.length) {
                          return (
                            <div className="bg-white border border-[#DCE6F1] p-3 rounded-lg shadow-md font-mono text-xs">
                              <p className="font-bold text-[#163B70] mb-1">{label}</p>
                              {payload.map((p: any, i: number) => (
                                <p key={i} style={{ color: p.color }}>
                                  {p.name}: {p.value}%
                                </p>
                              ))}
                            </div>
                          );
                        }
                        return null;
                      }}
                    />
                    <Legend wrapperStyle={{ fontFamily: 'monospace', fontSize: 11, paddingTop: 8 }} />
                    <Bar dataKey="Logistic Regression" fill="#2563EB" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Random Forest" fill="#10B981" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {/* Dataset Management & Import Tab */}
          <div className="bg-white border border-[#DCE6F1] rounded-2xl p-6 shadow-sm space-y-4">
            <h3 className="text-sm font-semibold font-mono tracking-wider text-[#163B70] uppercase flex items-center gap-2">
              <Database className="w-4 h-4 text-[#2563EB]" /> Dataset Management & CSV Ingestion
            </h3>

            {datasetStatus && (
              <div className="p-3 bg-emerald-50 border border-emerald-200 text-emerald-800 rounded-lg text-xs font-mono shadow-sm">
                {datasetStatus}
              </div>
            )}

            <form onSubmit={handleImportDataset} className="grid grid-cols-1 md:grid-cols-4 gap-4 font-mono text-xs">
              <div>
                <label className="block text-[#163B70] font-semibold mb-1">Dataset Name</label>
                <input
                  type="text"
                  value={datasetName}
                  onChange={(e) => setDatasetName(e.target.value)}
                  placeholder="e.g. Nazario Phishing Corpus 2024"
                  className="w-full px-3 py-2 bg-white border border-[#DCE6F1] rounded-lg text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                />
              </div>

              <div>
                <label className="block text-[#163B70] font-semibold mb-1">Data Type</label>
                <select
                  value={datasetType}
                  onChange={(e) => setDatasetType(e.target.value)}
                  className="w-full px-3 py-2 bg-white border border-[#DCE6F1] rounded-lg text-[#172B4D] focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
                >
                  <option value="email">Email Phishing (sender, subject, body, label)</option>
                  <option value="url">URL Classification (url, label)</option>
                </select>
              </div>

              <div>
                <label className="block text-[#163B70] font-semibold mb-1">Select CSV File</label>
                <input
                  type="file"
                  accept=".csv"
                  onChange={(e) => e.target.files && setDatasetFile(e.target.files[0])}
                  className="w-full text-xs text-[#64748B] file:mr-2 file:py-1.5 file:px-3 file:rounded-md file:border-0 file:bg-[#EFF6FF] file:text-[#2563EB] file:font-mono file:cursor-pointer"
                />
              </div>

              <div className="flex items-end">
                <Button
                  type="submit"
                  disabled={!datasetFile || !datasetName}
                  className="w-full py-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white rounded-lg font-bold flex items-center justify-center gap-1.5 cursor-pointer shadow-sm"
                >
                  <Upload className="w-4 h-4" /> Import CSV
                </Button>
              </div>
            </form>
          </div>
        </main>
      </div>
    </div>
  );
};
