import {useEffect,useState} from 'react';
import type {Config} from './types';

export const typeLabel=(type:string)=>type.replace(/([a-z])([A-Z])/g,'$1 $2');
const HELP:Record<string,string>={Business:'People, roles, processes, services and business information.',Application:'Software components, interfaces, behaviour and data objects.',Technology:'Networks, devices, platforms, infrastructure services and artifacts.',Physical:'Equipment, facilities, distribution networks and materials.',Motivation:'Goals, requirements, drivers, principles and stakeholders.',Strategy:'Capabilities, resources, value streams and courses of action.','Implementation & migration':'Work packages, deliverables, migration events and transition states.',Composite:'Locations and groups spanning other categories.'};
const ALIASES:Record<string,string>={CommunicationNetwork:'network component network segment vpc subnet lan wan',Node:'server virtual machine vm host',SystemSoftware:'operating system runtime middleware',Device:'hardware router switch firewall',Path:'network connection link',Artifact:'file binary executable certificate',Facility:'building datacenter data centre'};
export function typeCategories(config:Config):Record<string,string[]>{
 if(config.typeGroups)return Object.fromEntries(Object.entries(config.typeGroups).map(([group,types])=>[group,types.filter(t=>config.types.includes(t))]).filter(([,types])=>types.length));
 // Older running servers can still expose the former 12-type catalogue.
 const groups:Record<string,string[]>={};for(const type of config.types){const category=type.startsWith('Business')?'Business':type.startsWith('Application')||type==='DataObject'?'Application':'Technology';(groups[category]||=[]).push(type)}return groups;
}
export function searchTypes(groups:Record<string,string[]>,query:string){
 const words=query.toLowerCase().trim().split(/\s+/).filter(Boolean);
 return Object.entries(groups).flatMap(([category,types])=>types.map(type=>({category,type}))).filter(({category,type})=>{const text=(category+' '+type+' '+typeLabel(type)+' '+(ALIASES[type]||'')).toLowerCase();return words.every(word=>text.includes(word))});
}
export function TypePicker({config,value,onChange}:{config:Config;value:string;onChange:(value:string)=>void}){
 const groups=typeCategories(config),categoryOf=(v:string)=>Object.keys(groups).find(g=>groups[g].includes(v))||'';
 const[category,setCategory]=useState(()=>categoryOf(value)),[query,setQuery]=useState('');
 useEffect(()=>{if(value)setCategory(categoryOf(value))},[value,config]);
 const matches=query.trim()?searchTypes(groups,query):[],available=groups[category]||[];
 return <fieldset className="type-picker cascading-types"><legend>ArchiMate element type</legend>
  <label className="type-picker-label" htmlFor="archimate-category">1. Category</label>
  <select id="archimate-category" aria-label="ArchiMate category" required value={category} onChange={e=>{setCategory(e.target.value);onChange('')}}><option value="" disabled>Choose a category</option>{Object.entries(groups).map(([group,types])=><option key={group} value={group}>{group} ({types.length})</option>)}</select>
  {category&&<p className="type-category-help">{HELP[category]}</p>}
  <label className="type-picker-label" htmlFor="archimate-element-type">2. Element type</label>
  <select id="archimate-element-type" aria-label="ArchiMate element type" required disabled={!category} value={available.includes(value)?value:''} onChange={e=>onChange(e.target.value)}><option value="" disabled>{category?'Choose an element type':'Select a category first'}</option>{available.map(type=><option key={type} value={type}>{typeLabel(type)}</option>)}</select>
  <div className="type-search-divider">Or search across all categories</div>
  <input type="search" aria-label="Search ArchiMate types" placeholder="Try network, service, process…" value={query} onChange={e=>setQuery(e.target.value)}/>
  {query.trim()&&<div className="type-search-results"><p role="status">{matches.length?`${matches.length} matching ${matches.length===1?'element type':'element types'}`:'No matching types. Try a broader term.'}</p><ul aria-label="Matching ArchiMate element types">{matches.map(({category:group,type})=><li key={type}><button type="button" onClick={()=>{setCategory(group);onChange(type);setQuery('')}}><strong>{typeLabel(type)}</strong><span>{group}{value===type?' · Selected':''}</span></button></li>)}</ul></div>}
  <small>{config.types.length} element types in {Object.keys(groups).length} categories · ArchiMate {config.languageVersion||'3.2'}</small>
  {config.types.length!==60&&<p className="type-catalogue-warning" role="status">The running server exposes {config.types.length} types. Stop it with Ctrl+C, run npm run dev again, then refresh to load all 60.</p>}
 </fieldset>
}
