import { GoogleGenAI, Type, GenerateContentResponse } from "@google/genai";
import { SecurityAnalysisResult, RiskLevel, Language } from "../types";

const parseAnalysis = (text: string, groundingUrls: string[] = []): SecurityAnalysisResult => {
  try {
    const cleanedText = text.replace(/```json/g, '').replace(/```/g, '').trim();
    const parsed = JSON.parse(cleanedText);

    // Defensive Coding: Ensure arrays are initialized to empty arrays if undefined
    return {
      ...parsed,
      riskScore: parsed.riskScore || 0,
      riskLevel: parsed.riskLevel || RiskLevel.MODERATE,
      verdict: parsed.verdict || "Analysis Completed",
      analysisPoints: parsed.analysisPoints || [],
      dangerousCombinations: parsed.dangerousCombinations || [],
      permissionClarifications: parsed.permissionClarifications || [],
      recommendation: parsed.recommendation || "Review permissions carefully.",
      developerAnalysis: parsed.developerAnalysis || { credibility: "MEDIUM", notes: "No data available." },
      descriptionAnalysis: parsed.descriptionAnalysis || { isMisleading: false, notes: "No data available." },
      
      // Handle nested optional objects safely
      userSentiment: parsed.userSentiment ? {
        sentiment: parsed.userSentiment.sentiment || "NEUTRAL",
        commonComplaints: parsed.userSentiment.commonComplaints || []
      } : undefined,

      detectedMetadata: parsed.detectedMetadata ? {
        ...parsed.detectedMetadata,
        permissions: parsed.detectedMetadata.permissions || []
      } : undefined,

      groundingUrls: groundingUrls
    } as SecurityAnalysisResult;

  } catch (e) {
    console.error("Failed to parse Gemini response", e);
    return {
      riskScore: 0,
      riskLevel: RiskLevel.MODERATE,
      verdict: "Analysis Failed",
      analysisPoints: ["Could not process AI response.", "Please check your API key or network."],
      dangerousCombinations: [],
      permissionClarifications: [],
      developerAnalysis: { credibility: "MEDIUM", notes: "Could not analyze" },
      descriptionAnalysis: { isMisleading: false, notes: "Could not analyze" },
      recommendation: "Try again later.",
      groundingUrls: []
    };
  }
};

const getLanguageName = (lang: Language): string => {
  switch (lang) {
    case 'ru': return 'Russian';
    case 'uz': return 'Uzbek (O\'zbek tili)';
    default: return 'English';
  }
};

export const analyzeAppSecurity = async (
  appName: string,
  category: string,
  permissions: string[],
  language: Language,
  storeLink?: string,
  manualDetails?: { developer: string; description: string },
  apkFile?: { name: string; size: number },
  sha256Hash?: string
): Promise<SecurityAnalysisResult> => {
  
  if (!process.env.API_KEY) {
    throw new Error("API Key is missing. Please set process.env.API_KEY.");
  }

  const ai = new GoogleGenAI({ apiKey: process.env.API_KEY });
  const langName = getLanguageName(language);

  let prompt = '';
  let tools = [];

  const commonInstructions = `
    STYLE GUIDELINES:
    - **No AI Traces**: Do not use phrases like "Based on the analysis", "As an AI", or "Here is the report". Just state the facts directly.
    - **Clean Text**: Do not use Markdown bolding (like **text**) inside the JSON string values.
    - **Plain Explanations**: In 'permissionClarifications', explain what the permission allows physically (e.g., "Allows the app to read your private bank SMS codes").
    - **User Friendly**: Keep the language simple, direct, and easy for a non-technical user to understand.
    - **LANGUAGE**: The OUTPUT JSON values MUST be strictly in ${langName} language. Translate all descriptions, notes, and explanations to ${langName}.
  `;

  if (apkFile) {
    // APK FILE MODE: Heuristic Analysis + Hash Lookup
    // Enable Google Search to look up the hash
    tools = [{ googleSearch: {} }];
    
    prompt = `
      Role: You are a Malware Analyst specializing in Android APK safety and Threat Intelligence.
      Task: Analyze the potential risk of an APK file based on its metadata and digital footprint.
      
      ${commonInstructions}

      FILE DETAILS:
      - File Name: "${apkFile.name}"
      - File Size: ${(apkFile.size / (1024 * 1024)).toFixed(2)} MB
      - SHA-256 Hash: "${sha256Hash || 'Not provided'}"
      
      INVESTIGATION STEPS:
      1. **Threat Intelligence Lookup**: Use Google Search to find this SHA-256 hash on VirusTotal, HybridAnalysis, or JoeSandbox.
         - If found and flagged by multiple engines, assume it is MALWARE.
         - If found and marked safe/clean, trust that verdict.
         - If not found, rely on heuristic analysis.
      2. **Heuristic Check**: Analyze filename for keywords like "mod", "hack", "crack".
      3. **Sideloading Risks**: Explain risks of installing raw APKs.
      
      OUTPUT JSON STRUCTURE (Strictly follow this):
      {
        "riskScore": number (0-100),
        "riskLevel": "SAFE" | "MODERATE" | "HIGH" | "CRITICAL",
        "verdict": "Short headline (e.g., 'Malicious Hash Detected' or 'Generic APK File') in ${langName}",
        "developerAnalysis": {
           "credibility": "LOW", 
           "notes": "State if the hash was found in public threat databases. (In ${langName})"
        },
        "descriptionAnalysis": {
           "isMisleading": boolean,
           "notes": "Analyze if the filename suggests paid features for free. (In ${langName})"
        },
        "analysisPoints": ["Hash lookup result in ${langName}", "Filename heuristic result in ${langName}"],
        "dangerousCombinations": ["Unknown Source Installation"],
        "permissionClarifications": [
           { "permission": "INSTALL_PACKAGES", "explanation": "This file can install other software on your device. (In ${langName})" }
        ],
        "recommendation": "Advice on whether to install or delete this file. (In ${langName})",
        "detectedMetadata": {
           "name": "${apkFile.name}",
           "category": "Raw APK File",
           "developer": "Unknown Source",
           "downloads": "N/A",
           "permissions": ["Unknown (Static Scan)"]
        }
      }
    `;
  } else if (storeLink) {
    // LINK MODE: Deep Web Search Analysis
    tools = [{ googleSearch: {} }];
    prompt = `
      Role: You are a senior Mobile Security & Malware Analyst (Forensic Specialist).
      Task: Perform a deep security audit of the mobile app found at: "${storeLink}".
      
      ${commonInstructions}

      INVESTIGATION STEPS (Use Google Search):
      1. **Reputation Check**: Search for the app link on VirusTotal or security blogs.
      2. **Metadata Extraction**: Find App Name, Developer Name, Description, Downloads count, and Rating.
      3. **Permission Scan**: Identify requested permissions (especially dangerous ones like SMS, Accessibility, Overlay).
      4. **Developer Background**: Search for the developer. Are they a known reputable company?
      5. **Sentiment Analysis**: Analyze user reviews for "Scam", "Fraud", "Virus".

      OUTPUT JSON STRUCTURE (Strictly follow this):
      {
        "riskScore": number (0-100),
        "riskLevel": "SAFE" | "MODERATE" | "HIGH" | "CRITICAL",
        "verdict": "Short headline (e.g. 'Suspected Ad-Fraud' or 'Legitimate Utility') in ${langName}",
        "developerAnalysis": {
           "credibility": "LOW" | "MEDIUM" | "HIGH",
           "notes": "Explain developer reputation in ${langName}."
        },
        "descriptionAnalysis": {
           "isMisleading": boolean,
           "notes": "Does the functionality justify the permissions? (In ${langName})"
        },
        "userSentiment": {
           "sentiment": "NEGATIVE" | "NEUTRAL" | "POSITIVE",
           "commonComplaints": ["complaint 1 in ${langName}", "complaint 2 in ${langName}"]
        },
        "analysisPoints": ["Deep insight 1 in ${langName}", "Deep insight 2 in ${langName}"],
        "dangerousCombinations": ["Perm A + Perm B"],
        "permissionClarifications": [
           { "permission": "READ_SMS", "explanation": "This allows the app to read your private messages and OTP codes. (In ${langName})" }
        ],
        "recommendation": "Actionable advice in ${langName}.",
        "detectedMetadata": {
           "name": "App Name",
           "category": "Category",
           "developer": "Dev Name",
           "downloads": "e.g. 1M+",
           "permissions": ["Perm 1", "Perm 2"]
        }
      }
    `;
  } else {
    // MANUAL MODE: Logic & Text Analysis
    prompt = `
      Role: You are a senior Mobile Security Analyst.
      Task: Analyze an app based on provided details for potential security threats.
      
      ${commonInstructions}

      INPUT DATA:
      - Name: "${appName}"
      - Category: "${category}"
      - Developer Name: "${manualDetails?.developer || 'Unknown'}"
      - Description/Purpose: "${manualDetails?.description || 'No description provided'}"
      - Requested Permissions: ${JSON.stringify(permissions)}

      ANALYSIS HEURISTICS:
      1. **Description vs. Capability**: Read the description carefully. Does the text promise "Free Money", "Crypto Mining", or unrealistic features? 
      2. **Developer Legitimacy**: If the developer name looks like a random string or impersonates a brand, flag it.
      3. **Least Privilege**: Does a "${category}" app described as "${manualDetails?.description?.substring(0, 50)}..." actually need these permissions?
      
      OUTPUT JSON STRUCTURE (Strictly follow this):
      {
        "riskScore": number (0-100),
        "riskLevel": "SAFE" | "MODERATE" | "HIGH" | "CRITICAL",
        "verdict": "Short headline in ${langName}",
        "developerAnalysis": {
           "credibility": "LOW" | "MEDIUM" | "HIGH",
           "notes": "Analysis of developer name/context in ${langName}."
        },
        "descriptionAnalysis": {
           "isMisleading": boolean,
           "notes": "Is the description suspicious or mismatched with permissions? (In ${langName})"
        },
        "analysisPoints": ["Insight 1 in ${langName}", "Insight 2 in ${langName}"],
        "dangerousCombinations": ["Perm A + Perm B"],
        "permissionClarifications": [
           { "permission": "Permission Name", "explanation": "Simple explanation of what this allows in ${langName}." }
        ],
        "recommendation": "Advice in ${langName}."
      }
    `;
  }

  try {
    const response: GenerateContentResponse = await ai.models.generateContent({
      model: 'gemini-3-pro-preview', // Upgraded to Pro for better reasoning
      contents: prompt,
      config: {
        tools: tools.length > 0 ? tools : undefined,
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            riskScore: { type: Type.INTEGER },
            riskLevel: { type: Type.STRING, enum: ["SAFE", "MODERATE", "HIGH", "CRITICAL"] },
            verdict: { type: Type.STRING },
            developerAnalysis: {
              type: Type.OBJECT,
              properties: {
                credibility: { type: Type.STRING, enum: ["LOW", "MEDIUM", "HIGH"] },
                notes: { type: Type.STRING }
              }
            },
            descriptionAnalysis: {
              type: Type.OBJECT,
              properties: {
                isMisleading: { type: Type.BOOLEAN },
                notes: { type: Type.STRING }
              }
            },
            userSentiment: {
              type: Type.OBJECT,
              properties: {
                sentiment: { type: Type.STRING, enum: ["NEGATIVE", "NEUTRAL", "POSITIVE"] },
                commonComplaints: { type: Type.ARRAY, items: { type: Type.STRING } }
              },
              nullable: true
            },
            analysisPoints: { type: Type.ARRAY, items: { type: Type.STRING } },
            dangerousCombinations: { type: Type.ARRAY, items: { type: Type.STRING } },
            permissionClarifications: { 
              type: Type.ARRAY, 
              items: { 
                type: Type.OBJECT,
                properties: {
                  permission: { type: Type.STRING },
                  explanation: { type: Type.STRING }
                } 
              } 
            },
            recommendation: { type: Type.STRING },
            detectedMetadata: {
              type: Type.OBJECT,
              properties: {
                name: { type: Type.STRING },
                category: { type: Type.STRING },
                developer: { type: Type.STRING },
                downloads: { type: Type.STRING },
                permissions: { type: Type.ARRAY, items: { type: Type.STRING } }
              },
              nullable: true
            }
          },
          required: ["riskScore", "riskLevel", "verdict", "developerAnalysis", "descriptionAnalysis", "analysisPoints", "dangerousCombinations", "permissionClarifications", "recommendation"]
        }
      }
    });

    // Extract Grounding URLs
    const groundingUrls: string[] = [];
    if (response.candidates?.[0]?.groundingMetadata?.groundingChunks) {
      response.candidates[0].groundingMetadata.groundingChunks.forEach(chunk => {
        if (chunk.web?.uri) {
          groundingUrls.push(chunk.web.uri);
        }
      });
    }

    return parseAnalysis(response.text || "{}", groundingUrls);
  } catch (error) {
    console.error("Gemini API Error:", error);
    throw error;
  }
};