import React from 'react';
import { PERMISSIONS_DB, TRANSLATIONS } from '../constants';
import { PermissionLevel, Language } from '../types';
import { ShieldAlert, ShieldCheck } from 'lucide-react';

interface PermissionSelectorProps {
  selectedPermissions: string[];
  onChange: (permissions: string[]) => void;
  lang: Language;
}

const PermissionSelector: React.FC<PermissionSelectorProps> = ({ selectedPermissions, onChange, lang }) => {
  
  const togglePermission = (id: string) => {
    if (selectedPermissions.includes(id)) {
      onChange(selectedPermissions.filter(p => p !== id));
    } else {
      onChange([...selectedPermissions, id]);
    }
  };

  const descriptions = TRANSLATIONS[lang].permissionDescriptions;

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 max-h-96 overflow-y-auto pr-2 custom-scrollbar">
      {PERMISSIONS_DB.map((perm) => {
        const isSelected = selectedPermissions.includes(perm.id);
        const isDangerous = perm.level === PermissionLevel.DANGEROUS;
        const desc = descriptions[perm.id as keyof typeof descriptions] || perm.name;

        return (
          <div 
            key={perm.id}
            onClick={() => togglePermission(perm.id)}
            className={`
              cursor-pointer p-3 rounded-lg border flex items-center justify-between transition-all
              ${isSelected 
                ? (isDangerous ? 'bg-red-50 dark:bg-red-900/20 border-red-500' : 'bg-emerald-50 dark:bg-emerald-900/20 border-emerald-500') 
                : 'bg-white dark:bg-security-card border-slate-200 dark:border-slate-700 hover:border-slate-400 dark:hover:border-slate-500'}
            `}
          >
            <div className="flex items-center gap-3">
              {isDangerous ? (
                <ShieldAlert className={`w-5 h-5 ${isSelected ? 'text-red-500 dark:text-red-400' : 'text-slate-400 dark:text-slate-500'}`} />
              ) : (
                <ShieldCheck className={`w-5 h-5 ${isSelected ? 'text-emerald-500 dark:text-emerald-400' : 'text-slate-400 dark:text-slate-500'}`} />
              )}
              <div className="flex flex-col">
                <span className={`font-mono text-xs font-bold ${isSelected ? 'text-slate-900 dark:text-white' : 'text-slate-600 dark:text-slate-400'}`}>
                  {perm.name}
                </span>
                <span className="text-[10px] text-slate-500 dark:text-slate-400">{desc}</span>
              </div>
            </div>
            <div className={`w-4 h-4 rounded-full border ${isSelected ? (isDangerous ? 'bg-red-500 border-red-500' : 'bg-emerald-500 border-emerald-500') : 'border-slate-300 dark:border-slate-600'}`}></div>
          </div>
        );
      })}
    </div>
  );
};

export default PermissionSelector;