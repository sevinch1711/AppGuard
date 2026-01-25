import React from 'react';
import { SecurityAnalysisResult, RiskLevel, Language } from '../types';
import { TRANSLATIONS } from '../constants';
import RiskGauge from './RiskGauge';
import { AlertTriangle, CheckCircle, XCircle, FileWarning, Search, User, FileText, MessageSquare, Lock, Eye, Globe } from 'lucide-react';

interface AnalysisResultProps {
  result: SecurityAnalysisResult;
  onReset: () => void;
  lang: Language;
}

const AnalysisResult: React.FC<AnalysisResultProps> = ({ result, onReset, lang }) => {
  const t = TRANSLATIONS[lang];

  const getHeaderColor = () => {
    switch (result.riskLevel) {
      case RiskLevel.SAFE: return 'text-emerald-500 dark:text-emerald-400 border-emerald-500/50 bg-emerald-100 dark:bg-emerald-900/10';
      case RiskLevel.MODERATE: return 'text-amber-500 dark:text-amber-400 border-amber-500/50 bg-amber-100 dark:bg-amber-900/10';
      case RiskLevel.HIGH:
      case RiskLevel.CRITICAL: return 'text-red-500 dark:text-red-400 border-red-500/50 bg-red-100 dark:bg-red-900/10';
      default: return 'text-slate-500 dark:text-slate-400';
    }
  };

  return (
    <div className="animate-fade-in space-y-6">
      {/* Top Banner */}
      <div className={`p-5 rounded-xl border ${getHeaderColor()} flex flex-col md:flex-row items-center justify-between shadow-lg gap-4 md:gap-0`}>
        <div className="flex items-center gap-5">
          {result.riskLevel === RiskLevel.SAFE ? <CheckCircle className="w-10 h-10" /> : 
           result.riskLevel === RiskLevel.MODERATE ? <AlertTriangle className="w-10 h-10" /> : 
           <XCircle className="w-10 h-10" />}
          <div>
            <h2 className="text-2xl font-bold uppercase tracking-wider">{result.verdict}</h2>
            <p className="text-sm opacity-90 font-medium">{t.threatLevel}: {result.riskLevel}</p>
          </div>
        </div>
        <button 
          onClick={onReset}
          className="px-5 py-2.5 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 rounded-lg text-sm font-semibold transition-colors border border-slate-300 dark:border-slate-600 shadow-md text-slate-700 dark:text-slate-200"
        >
          {t.newAnalysis}
        </button>
      </div>

      {/* Detected Info Banner (If from Link) */}
      {result.detectedMetadata && (
        <div className="bg-blue-50 dark:bg-blue-950/30 border border-blue-500/20 p-4 rounded-xl flex flex-col md:flex-row gap-4 text-sm shadow-sm">
          <div className="flex-1 space-y-1">
             <div className="flex items-center gap-2 text-blue-600 dark:text-blue-300 font-bold uppercase text-xs">
               <Search className="w-3 h-3" /> {t.detectedProfile}
             </div>
             <div className="grid grid-cols-2 md:grid-cols-4 gap-4 pt-2">
                <div>
                  <span className="text-slate-500 dark:text-slate-500 block text-xs">{t.appName}</span>
                  <span className="text-slate-800 dark:text-slate-200 font-medium">{result.detectedMetadata.name}</span>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-500 block text-xs">{t.developer}</span>
                  <span className="text-slate-800 dark:text-slate-200 font-medium">{result.detectedMetadata.developer}</span>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-500 block text-xs">{t.category}</span>
                  <span className="text-slate-800 dark:text-slate-200 font-medium">{result.detectedMetadata.category}</span>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-500 block text-xs">{t.downloads}</span>
                  <span className="text-slate-800 dark:text-slate-200 font-medium">{result.detectedMetadata.downloads || 'N/A'}</span>
                </div>
             </div>
          </div>
        </div>
      )}

      {/* VirusTotal Integration Banner */}
      {result.virusTotalUrl && (
        <div className="bg-indigo-50 dark:bg-indigo-900/20 border border-indigo-500/20 p-5 rounded-xl flex flex-col md:flex-row items-center justify-between gap-4 shadow-sm">
           <div className="flex items-start gap-4">
              <div className="p-3 bg-indigo-100 dark:bg-indigo-500/20 rounded-lg">
                 <Globe className="w-6 h-6 text-indigo-600 dark:text-indigo-400" />
              </div>
              <div>
                 <h3 className="text-indigo-900 dark:text-indigo-200 font-bold text-sm uppercase">{t.virusTotal}</h3>
                 <p className="text-indigo-700 dark:text-indigo-300/80 text-sm mt-1 max-w-xl">
                    {t.vtDescription}
                 </p>
              </div>
           </div>
           <a 
             href={result.virusTotalUrl} 
             target="_blank" 
             rel="noopener noreferrer"
             className="whitespace-nowrap px-6 py-3 bg-indigo-600 hover:bg-indigo-700 text-white font-bold rounded-lg text-sm shadow-lg shadow-indigo-500/20 transition-all hover:scale-105 flex items-center gap-2"
           >
             {t.viewReport} <Globe className="w-4 h-4" />
           </a>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Col: Gauge & Hard Facts */}
        <div className="space-y-6">
          <div className="bg-white dark:bg-security-card p-6 rounded-xl border border-slate-200 dark:border-slate-700 shadow-xl relative overflow-hidden transition-colors">
            <div className="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-blue-500 to-purple-500"></div>
            <h3 className="text-slate-500 dark:text-slate-400 text-sm font-bold mb-4 uppercase tracking-widest text-center">{t.securityScore}</h3>
            {/* Fix: Pass translated label */}
            <RiskGauge score={result.riskScore} level={result.riskLevel} label={t.riskScore} />
          </div>
          
          {/* Permission Clarification Card */}
          {result.permissionClarifications && result.permissionClarifications.length > 0 && (
             <div className="bg-white dark:bg-security-card p-5 rounded-xl border border-slate-200 dark:border-slate-700 shadow-lg transition-colors">
                <h3 className="text-slate-500 dark:text-slate-400 text-xs font-bold mb-3 uppercase flex items-center gap-2">
                  <Eye className="w-4 h-4" /> {t.capabilities}
                </h3>
                <div className="space-y-3 max-h-80 overflow-y-auto pr-2 custom-scrollbar">
                  {result.permissionClarifications.map((item, idx) => (
                    <div key={idx} className="bg-slate-50 dark:bg-slate-800/50 p-3 rounded-lg border border-slate-200 dark:border-slate-700/50 break-words">
                      <div className="flex items-center gap-2 mb-1">
                        <Lock className="w-3 h-3 text-amber-500 dark:text-amber-400 shrink-0" />
                        <span className="text-xs font-bold text-slate-700 dark:text-slate-200 font-mono break-all">{item.permission}</span>
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400 leading-snug">
                        {item.explanation}
                      </p>
                    </div>
                  ))}
                </div>
             </div>
          )}

          {/* Dangerous Combos */}
          {result.dangerousCombinations && result.dangerousCombinations.length > 0 && (
             <div className="bg-red-50 dark:bg-red-950/20 p-5 rounded-xl border border-red-200 dark:border-red-900/40 shadow-lg">
               <h3 className="text-red-500 dark:text-red-400 text-xs font-bold mb-3 flex items-center gap-2 uppercase">
                 <FileWarning className="w-4 h-4" /> {t.criticalFlags}
               </h3>
               <ul className="space-y-2">
                 {result.dangerousCombinations.map((combo, idx) => (
                   <li key={idx} className="text-xs bg-red-100 dark:bg-red-900/40 text-red-800 dark:text-red-100 px-3 py-2 rounded border border-red-200 dark:border-red-800/50 flex items-start gap-2 break-words">
                     <span className="mt-1 w-1 h-1 rounded-full bg-red-500 shrink-0"></span>
                     <span>{combo}</span>
                   </li>
                 ))}
               </ul>
             </div>
          )}
        </div>

        {/* Right Col: Deep Analysis */}
        <div className="lg:col-span-2 space-y-6">
          
          {/* Description & Context Analysis */}
          <div className="bg-white dark:bg-security-card p-6 rounded-xl border border-slate-200 dark:border-slate-700 shadow-xl transition-colors">
             <h3 className="text-slate-500 dark:text-slate-400 text-sm font-bold mb-4 flex items-center gap-2 uppercase">
               <FileText className="w-4 h-4" /> {t.contextLogic}
             </h3>
             <div className={`p-3 rounded-lg border mb-4 text-sm ${
                result.descriptionAnalysis.isMisleading 
                  ? 'bg-red-50 dark:bg-red-900/10 border-red-200 dark:border-red-500/30 text-red-700 dark:text-red-200' 
                  : 'bg-emerald-50 dark:bg-emerald-900/10 border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-200'
             }`}>
                <strong>{t.verdictLabel} </strong> 
                {result.descriptionAnalysis.isMisleading 
                  ? t.verdictMismatch 
                  : t.verdictMatch}
             </div>
             <p className="text-slate-700 dark:text-slate-300 text-sm leading-relaxed">
               {result.descriptionAnalysis.notes}
             </p>
          </div>

          {/* User Sentiment (If available) */}
          {result.userSentiment && (
            <div className="bg-white dark:bg-security-card p-6 rounded-xl border border-slate-200 dark:border-slate-700 shadow-xl transition-colors">
              <h3 className="text-slate-500 dark:text-slate-400 text-sm font-bold mb-4 flex items-center gap-2 uppercase">
                <MessageSquare className="w-4 h-4" /> {t.sentiment}
              </h3>
              <div className="flex items-center gap-3 mb-4">
                 <span className={`text-sm font-bold px-3 py-1 rounded-full ${
                    result.userSentiment.sentiment === 'POSITIVE' ? 'bg-emerald-100 dark:bg-emerald-500/20 text-emerald-600 dark:text-emerald-400' :
                    result.userSentiment.sentiment === 'NEGATIVE' ? 'bg-red-100 dark:bg-red-500/20 text-red-600 dark:text-red-400' :
                    'bg-slate-100 dark:bg-slate-500/20 text-slate-600 dark:text-slate-400'
                 }`}>
                   {t.overall} {result.userSentiment.sentiment}
                 </span>
              </div>
              {result.userSentiment.commonComplaints && result.userSentiment.commonComplaints.length > 0 && (
                <div>
                   <span className="text-xs text-slate-500 dark:text-slate-500 uppercase font-bold">{t.keywords}</span>
                   <div className="flex flex-wrap gap-2 mt-2">
                      {result.userSentiment.commonComplaints.map((c, i) => (
                        <span key={i} className="text-xs bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 px-2 py-1 rounded border border-slate-200 dark:border-slate-700">
                          "{c}"
                        </span>
                      ))}
                   </div>
                </div>
              )}
            </div>
          )}

          {/* Developer Credibility */}
          <div className="bg-white dark:bg-security-card p-6 rounded-xl border border-slate-200 dark:border-slate-700 shadow-lg transition-colors">
             <h3 className="text-slate-500 dark:text-slate-400 text-xs font-bold mb-3 uppercase flex items-center gap-2">
               <User className="w-4 h-4" /> {t.devAnalysis}
             </h3>
             <div className="flex items-center gap-3 mb-3">
                <span className="text-slate-600 dark:text-slate-300 text-sm">{t.trustLevel}</span>
                <span className={`text-xs font-bold px-2 py-0.5 rounded ${
                  result.developerAnalysis.credibility === 'HIGH' ? 'bg-emerald-100 dark:bg-emerald-500/20 text-emerald-600 dark:text-emerald-400' :
                  result.developerAnalysis.credibility === 'MEDIUM' ? 'bg-amber-100 dark:bg-amber-500/20 text-amber-600 dark:text-amber-400' :
                  'bg-red-100 dark:bg-red-500/20 text-red-600 dark:text-red-400'
                }`}>
                  {result.developerAnalysis.credibility}
                </span>
             </div>
             <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
               {result.developerAnalysis.notes}
             </p>
          </div>

          {/* AI Reasoning Points */}
          <div className="bg-white dark:bg-security-card p-6 rounded-xl border border-slate-200 dark:border-slate-700 shadow-xl transition-colors">
            <h3 className="text-slate-500 dark:text-slate-400 text-sm font-bold mb-4 uppercase">{t.forensicReport}</h3>
            <ul className="space-y-4">
              {result.analysisPoints?.map((point, idx) => (
                <li key={idx} className="flex items-start gap-4 text-slate-700 dark:text-slate-300 text-sm leading-relaxed border-b border-slate-100 dark:border-slate-800 pb-3 last:border-0 last:pb-0">
                  <span className="mt-1 flex items-center justify-center w-5 h-5 rounded-full bg-blue-100 dark:bg-blue-900/50 text-blue-600 dark:text-blue-400 text-xs font-mono border border-blue-200 dark:border-blue-500/30 shrink-0">
                    {idx + 1}
                  </span>
                  {point}
                </li>
              ))}
            </ul>
          </div>
          
          {/* Grounding URLs */}
          {result.groundingUrls && result.groundingUrls.length > 0 && (
            <div className="bg-white dark:bg-security-card p-6 rounded-xl border border-slate-200 dark:border-slate-700 shadow-xl transition-colors">
              <h3 className="text-slate-500 dark:text-slate-400 text-sm font-bold mb-4 uppercase flex items-center gap-2">
                <Globe className="w-4 h-4" /> Sources
              </h3>
              <ul className="space-y-2">
                {result.groundingUrls.map((url, idx) => (
                  <li key={idx}>
                    <a href={url} target="_blank" rel="noopener noreferrer" className="text-blue-500 hover:underline text-sm truncate block">
                      {url}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Recommendation */}
          <div className="bg-gradient-to-r from-slate-100 to-slate-200 dark:from-slate-900 dark:to-slate-800 p-6 rounded-xl border-l-4 border-blue-500 shadow-xl">
             <h3 className="text-blue-600 dark:text-blue-400 text-xs font-bold mb-2 uppercase tracking-widest">{t.recommendation}</h3>
             <p className="text-slate-800 dark:text-white text-lg font-medium leading-relaxed">
               {result.recommendation}
             </p>
          </div>
        </div>
      </div>
    </div>
  );
};

export default AnalysisResult;