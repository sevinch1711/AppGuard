import React, { useState, useEffect } from 'react';
import { APP_CATEGORIES, TRANSLATIONS } from './constants';
import PermissionSelector from './components/PermissionSelector';
import AnalysisResult from './components/AnalysisResult';
import { SecurityAnalysisResult, Language } from './types';
import { analyzeAppSecurity } from './services/geminiService';
import { Shield, Smartphone, ChevronRight, Loader2, Activity, Link as LinkIcon, Edit3, User, FileText, UploadCloud, FileCode, Moon, Sun, Globe } from 'lucide-react';

// Helper to compute SHA-256 for VirusTotal Lookup
async function computeSHA256(data: ArrayBuffer | string): Promise<string> {
  const buffer = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

const App: React.FC = () => {
  // Theme & Language State - Default Language set to 'uz' (Uzbek)
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [lang, setLang] = useState<Language>('uz');
  
  // App Logic State
  const [mode, setMode] = useState<'manual' | 'link' | 'apk'>('manual');
  const [appName, setAppName] = useState('');
  const [developerName, setDeveloperName] = useState('');
  const [description, setDescription] = useState('');
  const [category, setCategory] = useState(APP_CATEGORIES[0]);
  const [storeLink, setStoreLink] = useState('');
  const [apkFile, setApkFile] = useState<File | null>(null);
  const [selectedPermissions, setSelectedPermissions] = useState<string[]>([]);
  
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<SecurityAnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Apply Theme
  useEffect(() => {
    if (theme === 'dark') {
      document.documentElement.classList.add('dark');
    } else {
      document.documentElement.classList.remove('dark');
    }
  }, [theme]);

  // Translation Helper
  const t = TRANSLATIONS[lang];

  const handleFileChange = (event: React.ChangeEvent<HTMLInputElement>) => {
    if (event.target.files && event.target.files[0]) {
      const file = event.target.files[0];
      if (file.name.endsWith('.apk')) {
        setApkFile(file);
        setError(null);
      } else {
        setError(t.errorApk);
        setApkFile(null);
      }
    }
  };

  const handleAnalyze = async () => {
    if (mode === 'manual') {
       if (selectedPermissions.length === 0) {
        setError(t.errorPerm);
        return;
      }
      if (!description.trim() || !developerName.trim()) {
        setError(t.errorDesc);
        return;
      }
    }
    
    if (mode === 'link' && !storeLink.trim()) {
      setError(t.errorLink);
      return;
    }

    if (mode === 'apk' && !apkFile) {
      setError(t.errorApk);
      return;
    }

    setError(null);
    setLoading(true);
    
    try {
      // 1. Calculate VirusTotal URL if applicable (Client-side logic)
      let vtUrl = '';
      let calculatedHash = '';

      if (mode === 'apk' && apkFile) {
        const arrayBuffer = await apkFile.arrayBuffer();
        calculatedHash = await computeSHA256(arrayBuffer);
        vtUrl = `https://www.virustotal.com/gui/file/${calculatedHash}`;
      } else if (mode === 'link' && storeLink) {
        // VirusTotal uses SHA-256 of the URL string for URL reports
        calculatedHash = await computeSHA256(storeLink.trim());
        vtUrl = `https://www.virustotal.com/gui/url/${calculatedHash}`;
      }

      // Get human readable category for AI prompt
      const readableCategory = t.categories[category as keyof typeof t.categories] || category;

      // 2. Perform AI Analysis
      const analysis = await analyzeAppSecurity(
        mode === 'manual' ? (appName || "Unknown App") : "Unknown App", 
        mode === 'manual' ? readableCategory : "Unknown Category", 
        selectedPermissions,
        lang, // Pass language to service
        mode === 'link' ? storeLink : undefined,
        mode === 'manual' ? { developer: developerName, description: description } : undefined,
        mode === 'apk' && apkFile ? { name: apkFile.name, size: apkFile.size } : undefined,
        calculatedHash // Pass the calculated hash
      );

      // 3. Merge VirusTotal data into result
      setResult({ ...analysis, virusTotalUrl: vtUrl || undefined });

    } catch (e) {
      setError(t.errorGen);
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const resetAnalysis = () => {
    setResult(null);
    setSelectedPermissions([]);
    setError(null);
    setStoreLink('');
    setApkFile(null);
  };

  const toggleTheme = () => setTheme(prev => prev === 'dark' ? 'light' : 'dark');

  return (
    <div className="min-h-screen font-sans transition-colors duration-300 bg-slate-50 dark:bg-security-dark dark:bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] dark:from-slate-900 dark:via-security-dark dark:to-black">
      <div className="max-w-6xl mx-auto p-6 md:p-12">
        
        {/* Header */}
        <header className="mb-10 flex flex-col md:flex-row md:items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-6 gap-4">
          <div className="flex items-center gap-4">
            <div className="p-3 bg-blue-100 dark:bg-blue-600/20 rounded-xl border border-blue-200 dark:border-blue-500/30">
              <Shield className="w-8 h-8 text-blue-600 dark:text-blue-400" />
            </div>
            <div>
              <h1 className="text-3xl font-bold bg-clip-text text-transparent bg-gradient-to-r from-blue-600 to-emerald-600 dark:from-blue-400 dark:to-emerald-400">
                {t.appTitle}
              </h1>
              <p className="text-slate-500 text-sm">{t.appSubtitle}</p>
            </div>
          </div>
          
          <div className="flex items-center gap-4 self-start md:self-auto">
             {/* Language Selector */}
             <div className="flex items-center bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg p-1">
                <button onClick={() => setLang('en')} className={`px-2 py-1 text-xs font-bold rounded ${lang === 'en' ? 'bg-blue-100 dark:bg-slate-700 text-blue-600 dark:text-white' : 'text-slate-400 hover:text-slate-600 dark:hover:text-slate-200'}`}>EN</button>
                <div className="w-px h-3 bg-slate-200 dark:bg-slate-700 mx-1"></div>
                <button onClick={() => setLang('ru')} className={`px-2 py-1 text-xs font-bold rounded ${lang === 'ru' ? 'bg-blue-100 dark:bg-slate-700 text-blue-600 dark:text-white' : 'text-slate-400 hover:text-slate-600 dark:hover:text-slate-200'}`}>RU</button>
                <div className="w-px h-3 bg-slate-200 dark:bg-slate-700 mx-1"></div>
                <button onClick={() => setLang('uz')} className={`px-2 py-1 text-xs font-bold rounded ${lang === 'uz' ? 'bg-blue-100 dark:bg-slate-700 text-blue-600 dark:text-white' : 'text-slate-400 hover:text-slate-600 dark:hover:text-slate-200'}`}>UZ</button>
             </div>

             {/* Theme Toggle */}
             <button 
               onClick={toggleTheme}
               className="p-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-blue-500 dark:text-slate-400 dark:hover:text-blue-400 transition-colors"
             >
               {theme === 'dark' ? <Sun className="w-5 h-5" /> : <Moon className="w-5 h-5" />}
             </button>

            <div className="hidden md:flex items-center gap-2 px-3 py-1 rounded-full bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-700">
              <Activity className="w-4 h-4 text-emerald-500" />
              <span className="text-xs text-slate-500 dark:text-slate-400">Online</span>
            </div>
          </div>
        </header>

        {/* Main Content */}
        {!result ? (
          <div className="animate-fade-in-up">
            
            {/* Mode Tabs */}
            <div className="flex justify-center mb-8">
              <div className="bg-white dark:bg-slate-900 p-1 rounded-xl border border-slate-200 dark:border-slate-800 inline-flex shadow-lg flex-wrap justify-center gap-1 md:gap-0">
                <button
                  onClick={() => setMode('manual')}
                  className={`flex items-center gap-2 px-6 py-2.5 rounded-lg text-sm font-medium transition-all ${mode === 'manual' ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm ring-1 ring-slate-200 dark:ring-slate-700' : 'text-slate-500 hover:text-slate-700 dark:hover:text-slate-300'}`}
                >
                  <Edit3 className="w-4 h-4" /> {t.manual}
                </button>
                <button
                  onClick={() => setMode('link')}
                  className={`flex items-center gap-2 px-6 py-2.5 rounded-lg text-sm font-medium transition-all ${mode === 'link' ? 'bg-blue-500 dark:bg-blue-600 text-white shadow-sm ring-1 ring-blue-500' : 'text-slate-500 hover:text-slate-700 dark:hover:text-slate-300'}`}
                >
                  <LinkIcon className="w-4 h-4" /> {t.link}
                </button>
                <button
                  onClick={() => setMode('apk')}
                  className={`flex items-center gap-2 px-6 py-2.5 rounded-lg text-sm font-medium transition-all ${mode === 'apk' ? 'bg-purple-500 dark:bg-purple-600 text-white shadow-sm ring-1 ring-purple-500' : 'text-slate-500 hover:text-slate-700 dark:hover:text-slate-300'}`}
                >
                  <UploadCloud className="w-4 h-4" /> {t.apk}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-8">
              {/* Left Column: Input Fields */}
              <div className="lg:col-span-5 space-y-6">
                
                {mode === 'manual' && (
                  <>
                    <div className="grid grid-cols-2 gap-4">
                      <div className="space-y-2">
                        <label className="text-xs font-bold uppercase tracking-wider text-slate-500">{t.appName}</label>
                        <div className="relative">
                          <Smartphone className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
                          <input 
                            type="text" 
                            value={appName}
                            onChange={(e) => setAppName(e.target.value)}
                            className="w-full bg-white dark:bg-security-card border border-slate-300 dark:border-slate-700 rounded-lg py-2 pl-9 pr-4 text-sm focus:ring-2 focus:ring-blue-500 outline-none text-slate-900 dark:text-slate-200"
                            placeholder={t.appNamePlaceholder}
                          />
                        </div>
                      </div>
                      <div className="space-y-2">
                        <label className="text-xs font-bold uppercase tracking-wider text-slate-500">{t.developer}</label>
                        <div className="relative">
                          <User className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
                          <input 
                            type="text" 
                            value={developerName}
                            onChange={(e) => setDeveloperName(e.target.value)}
                            className="w-full bg-white dark:bg-security-card border border-slate-300 dark:border-slate-700 rounded-lg py-2 pl-9 pr-4 text-sm focus:ring-2 focus:ring-blue-500 outline-none text-slate-900 dark:text-slate-200"
                            placeholder={t.devNamePlaceholder}
                          />
                        </div>
                      </div>
                    </div>

                    <div className="space-y-2">
                      <label className="text-xs font-bold uppercase tracking-wider text-slate-500">{t.category}</label>
                      <select 
                        value={category}
                        onChange={(e) => setCategory(e.target.value)}
                        className="w-full bg-white dark:bg-security-card border border-slate-300 dark:border-slate-700 rounded-lg py-2.5 px-4 text-sm focus:ring-2 focus:ring-blue-500 outline-none appearance-none text-slate-900 dark:text-slate-200"
                      >
                        {APP_CATEGORIES.map(cat => (
                          <option key={cat} value={cat}>
                             {t.categories[cat as keyof typeof t.categories]}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div className="space-y-2">
                       <label className="text-xs font-bold uppercase tracking-wider text-slate-500">{t.desc}</label>
                       <div className="relative">
                         <FileText className="absolute left-3 top-3 w-4 h-4 text-slate-500" />
                         <textarea 
                           value={description}
                           onChange={(e) => setDescription(e.target.value)}
                           className="w-full bg-white dark:bg-security-card border border-slate-300 dark:border-slate-700 rounded-lg py-2 pl-9 pr-4 text-sm focus:ring-2 focus:ring-blue-500 outline-none h-24 resize-none text-slate-900 dark:text-slate-200"
                           placeholder={t.descPlaceholder}
                         />
                       </div>
                    </div>
                  </>
                )}
                
                {mode === 'link' && (
                  <div className="space-y-4 py-6">
                    <div className="space-y-2">
                      <label className="text-xs font-bold uppercase tracking-wider text-slate-500">{t.storeLink}</label>
                      <div className="relative">
                        <LinkIcon className="absolute left-3 top-3 w-5 h-5 text-slate-500" />
                        <input 
                          type="text" 
                          value={storeLink}
                          onChange={(e) => setStoreLink(e.target.value)}
                          className="w-full bg-white dark:bg-security-card border border-slate-300 dark:border-slate-700 rounded-lg py-3 pl-10 pr-4 text-sm focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none transition-all text-slate-900 dark:text-slate-200"
                          placeholder="https://play.google.com/store/apps/details?id=..."
                        />
                      </div>
                      <button 
                        onClick={() => setStoreLink('https://play.google.com/store/apps/details?id=cz.mobilesoft.appblock&hl=ru')}
                        className="text-xs text-blue-500 dark:text-blue-400 hover:text-blue-600 dark:hover:text-blue-300 underline flex items-center gap-1 transition-colors"
                      >
                         {t.tryExample}
                      </button>
                    </div>
                    
                    <div className="bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-500/20 p-4 rounded-lg text-xs text-blue-800 dark:text-blue-200 space-y-2">
                      <p className="font-bold flex items-center gap-2"><Activity className="w-3 h-3" /> {t.deepScan}</p>
                      <ul className="list-disc list-inside opacity-80 space-y-1">
                         <li>Analyze Developer Reputation</li>
                         <li>Check User Reviews for "Scam" keywords</li>
                         <li>Verify Download vs Review count</li>
                         <li>Compare Description with Permissions</li>
                      </ul>
                    </div>
                  </div>
                )}

                {mode === 'apk' && (
                   <div className="space-y-4 py-6">
                     <label className="text-xs font-bold uppercase tracking-wider text-slate-500">{t.uploadApk}</label>
                     <div className="border-2 border-dashed border-slate-300 dark:border-slate-700 rounded-xl p-8 flex flex-col items-center justify-center bg-white dark:bg-slate-800/30 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors relative">
                        <input 
                          type="file" 
                          accept=".apk"
                          onChange={handleFileChange}
                          className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
                        />
                        {apkFile ? (
                          <div className="text-center">
                            <FileCode className="w-12 h-12 text-purple-500 dark:text-purple-400 mx-auto mb-2" />
                            <p className="text-slate-900 dark:text-white font-medium">{apkFile.name}</p>
                            <p className="text-slate-500 text-xs">{(apkFile.size / (1024 * 1024)).toFixed(2)} MB</p>
                            <p className="text-emerald-500 dark:text-emerald-400 text-xs mt-2 font-bold">{t.ready}</p>
                          </div>
                        ) : (
                          <div className="text-center">
                            <UploadCloud className="w-12 h-12 text-slate-400 dark:text-slate-500 mx-auto mb-2" />
                            <p className="text-slate-700 dark:text-slate-300 font-medium">{t.clickUpload}</p>
                            <p className="text-slate-500 text-xs mt-1">{t.dragDrop}</p>
                          </div>
                        )}
                     </div>

                     <div className="bg-purple-50 dark:bg-purple-900/20 border border-purple-200 dark:border-purple-500/20 p-4 rounded-lg text-xs text-purple-800 dark:text-purple-200 space-y-2">
                      <p className="font-bold flex items-center gap-2"><Activity className="w-3 h-3" /> {t.heuristic}</p>
                      <p className="opacity-80">
                         The AI will analyze the filename and metadata to detect suspicious patterns (e.g., "mod", "hack", "unlocked") often associated with malware in sideloaded apps.
                      </p>
                    </div>
                   </div>
                )}

                <div className="pt-2">
                  <button
                    onClick={handleAnalyze}
                    disabled={loading}
                    className={`
                      w-full py-4 rounded-xl font-bold text-lg shadow-lg shadow-blue-500/20 dark:shadow-blue-900/20 flex items-center justify-center gap-2 transition-all
                      ${loading ? 'bg-slate-300 dark:bg-slate-700 cursor-not-allowed text-slate-500 dark:text-slate-400' : 'bg-blue-600 hover:bg-blue-500 hover:scale-[1.02] text-white'}
                    `}
                  >
                    {loading ? (
                      <>
                        <Loader2 className="w-5 h-5 animate-spin" /> {mode === 'link' ? t.scanning : t.analyzing}
                      </>
                    ) : (
                      <>
                        {t.analyze} <ChevronRight className="w-5 h-5" />
                      </>
                    )}
                  </button>
                  {error && <p className="mt-3 text-red-500 dark:text-red-400 text-sm text-center bg-red-50 dark:bg-red-900/20 py-2 rounded border border-red-200 dark:border-red-900/50">{error}</p>}
                </div>
              </div>

              {/* Right Column: Permission Matrix or Link Graphic */}
              <div className="lg:col-span-7">
                {mode === 'manual' ? (
                  <div className="bg-white/50 dark:bg-security-card/50 rounded-2xl border border-slate-200 dark:border-slate-800 p-6 h-full flex flex-col shadow-sm">
                    <div className="flex items-center justify-between mb-4">
                      <h3 className="font-bold text-lg text-slate-700 dark:text-slate-300">{t.manifest}</h3>
                      <span className="text-xs bg-slate-200 dark:bg-slate-800 px-2 py-1 rounded text-slate-600 dark:text-slate-400">
                        {selectedPermissions.length} {t.selected}
                      </span>
                    </div>
                    <div className="flex-1 overflow-hidden">
                       <PermissionSelector 
                         selectedPermissions={selectedPermissions} 
                         onChange={setSelectedPermissions} 
                         lang={lang}
                       />
                    </div>
                  </div>
                ) : mode === 'link' ? (
                  <div className="bg-white/50 dark:bg-security-card/50 rounded-2xl border border-slate-200 dark:border-slate-800 p-8 h-full flex flex-col items-center justify-center text-center space-y-6 relative overflow-hidden shadow-sm">
                    <div className="absolute inset-0 bg-[url('https://www.transparenttextures.com/patterns/cubes.png')] opacity-5"></div>
                    <div className="w-24 h-24 bg-blue-100 dark:bg-blue-900/20 rounded-full flex items-center justify-center border border-blue-200 dark:border-blue-500/30 shadow-lg">
                      <LinkIcon className="w-10 h-10 text-blue-600 dark:text-blue-400" />
                    </div>
                    <div>
                      <h3 className="font-bold text-2xl text-slate-800 dark:text-slate-200 mb-2">Automated Store Forensics</h3>
                      <p className="text-slate-600 dark:text-slate-400 max-w-md mx-auto leading-relaxed">
                        Paste the official store link. Our AI agents will scrape the public listing, analyze the developer's history, read user sentiment, and cross-reference permissions with the app's stated purpose.
                      </p>
                    </div>
                  </div>
                ) : (
                  <div className="bg-white/50 dark:bg-security-card/50 rounded-2xl border border-slate-200 dark:border-slate-800 p-8 h-full flex flex-col items-center justify-center text-center space-y-6 relative overflow-hidden shadow-sm">
                     <div className="absolute inset-0 bg-[url('https://www.transparenttextures.com/patterns/cubes.png')] opacity-5"></div>
                     <div className="w-24 h-24 bg-purple-100 dark:bg-purple-900/20 rounded-full flex items-center justify-center border border-purple-200 dark:border-purple-500/30 shadow-lg">
                       <FileCode className="w-10 h-10 text-purple-600 dark:text-purple-400" />
                     </div>
                     <div>
                       <h3 className="font-bold text-2xl text-slate-800 dark:text-slate-200 mb-2">Static APK Analysis</h3>
                       <p className="text-slate-600 dark:text-slate-400 max-w-md mx-auto leading-relaxed">
                         Upload an APK file to check for suspicious naming conventions, risky file characteristics, and common malware signatures associated with sideloaded apps.
                       </p>
                     </div>
                  </div>
                )}
              </div>
              
            </div>
          </div>
        ) : (
          <AnalysisResult result={result} onReset={resetAnalysis} lang={lang} />
        )}
      </div>
    </div>
  );
};

export default App;