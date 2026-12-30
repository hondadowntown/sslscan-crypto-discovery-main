import React from 'react';
import catalogue from './archimate-notation.json';
export const NOTATION:Record<string,{category:string;icon:string;shape:string}>=catalogue;
export const ARCHIMATE_COLOURS:Record<string,string>={Business:'#ffffb5',Application:'#b5ffff',Technology:'#c9e7b7',Physical:'#c9e7b7',Motivation:'#ccccff',Strategy:'#f5deb3','Implementation & migration':'#ffe0e0',Composite:'#ffffff'};
export function ArchiMateSymbol({type,width=240,height=100}:{type:string;width?:number;height?:number}){
 const symbol=NOTATION[type];if(!symbol)throw Error('No ArchiMate notation for '+type);
 // ArchiMate iconic notation: the type-specific glyph is part of the symbol,
 // not an optional illustration. The same definition is used by the atlas and canvas.
 return <g data-archimate-symbol={type} data-notation-version="3.2"><rect x="1" y="1" width={width-2} height={height-2} rx={symbol.shape==='rounded'?14:0} fill={ARCHIMATE_COLOURS[symbol.category]} stroke="#66717d" strokeWidth="1.3"/><image href={symbol.icon} x={width-34} y="8" width="26" height="26" aria-hidden="true"/></g>;
}
export const RELATIONSHIP_NOTATION:Record<string,{start?:string;end?:string;dash?:string;meaning:string;readAs:string;example:string}>={
 Composition:{start:'diamond-filled',meaning:'A whole contains parts whose membership is tied to that whole.',readAs:'Whole → part; filled diamond at the whole.',example:'Payments application → its payment-validation component.'},
 Aggregation:{start:'diamond-hollow',meaning:'A whole groups parts that can also exist independently.',readAs:'Whole → member; hollow diamond at the whole.',example:'Application portfolio → payments application.'},
 Assignment:{start:'circle-filled',end:'arrow-filled',meaning:'Allocates responsibility, execution or performance to an active element.',readAs:'Performer → assigned behaviour.',example:'Payments application → payment validation function.'},
 Realization:{end:'triangle-hollow',dash:'7 4',meaning:'A more concrete element implements or makes a more abstract one possible.',readAs:'Realizing element → realized abstraction.',example:'Payment validation function → payment validation service.'},
 Serving:{end:'arrow-open',meaning:'An element provides functionality for another element.',readAs:'Provider → consumer.',example:'Identity service → payments application.'},
 Access:{dash:'2 4',meaning:'Behaviour or an active element reads, writes or accesses passive information.',readAs:'Accessor — information; arrows depend on the access mode.',example:'Payments application — transaction data object. Access mode is unspecified in the current model.'},
 Influence:{end:'arrow-open',dash:'7 4',meaning:'One motivation element affects another motivation element.',readAs:'Influencing element → affected element.',example:'Quantum threat assessment → confidentiality goal.'},
 Triggering:{end:'arrow-filled',meaning:'One event or behaviour precedes or initiates another.',readAs:'Trigger → subsequent behaviour or event.',example:'Payment received event → settlement process.'},
 Flow:{end:'arrow-filled',dash:'7 4',meaning:'Something is transferred between elements.',readAs:'Sender → recipient.',example:'Payments service → integration worker, carrying payment instructions.'},
 Specialization:{end:'triangle-hollow',meaning:'An element is a more specific kind of another element.',readAs:'Specialized element → general element.',example:'Merchant customer role → customer role.'},
 Association:{meaning:'A general relationship whose specific semantics have not been modeled.',readAs:'A — B; no implied flow, dependency direction or causality.',example:'Architecture assessment — relevant stakeholder.'}
};
function Decoration({kind}:{kind:string}){
 const common={stroke:'#536171',strokeWidth:1.3};
 if(kind==='diamond-filled'||kind==='diamond-hollow')return <path d="M0 0L7 -4L14 0L7 4Z" fill={kind==='diamond-filled'?'#536171':'white'} {...common}/>;
 if(kind==='circle-filled')return <circle cx="3" cy="0" r="3" fill="#536171" {...common}/>;
 if(kind==='triangle-hollow')return <path d="M-12 -6L0 0L-12 6Z" fill="white" {...common}/>;
 if(kind==='arrow-filled')return <path d="M-10 -4L0 0L-10 4Z" fill="#536171" {...common}/>;
 return <path d="M-9 -5L0 0L-9 5" fill="none" {...common}/>;
}
export function ArchiMateConnection({type,d,start,end,label,children}:{type:string;d:string;start:{x:number;y:number;angle:number};end:{x:number;y:number;angle:number};label?:string;children?:React.ReactNode}){
 const style=RELATIONSHIP_NOTATION[type];if(!style)throw Error('No relationship notation for '+type);
 return <g data-archimate-relationship={type} data-notation-version="3.2"><title>{`${label||type}: ${style.readAs}`}</title><path d={d} fill="none" stroke="#536171" strokeWidth="1.5" strokeDasharray={style.dash}/>{style.start&&<g transform={`translate(${start.x},${start.y}) rotate(${start.angle})`}><Decoration kind={style.start}/></g>}{style.end&&<g transform={`translate(${end.x},${end.y}) rotate(${end.angle})`}><Decoration kind={style.end}/></g>}{children}</g>;
}
export function RelationshipSample({type}:{type:string}){return <svg viewBox="0 0 240 55" role="img" aria-label={type+' relationship notation'}><ArchiMateConnection type={type} d="M24 28H215" start={{x:24,y:28,angle:0}} end={{x:215,y:28,angle:0}}/><text x="23" y="49" fontSize="9" fill="#9aa4b4">source</text><text x="188" y="49" fontSize="9" fill="#9aa4b4">target</text></svg>}
