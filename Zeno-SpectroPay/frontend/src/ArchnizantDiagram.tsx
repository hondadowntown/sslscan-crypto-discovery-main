import {useState} from 'react';
import geometry from '../../shared/archnizant-geometry.json';
import {useFittedViewport} from './useFittedViewport';
type Rect={x:number;y:number;w:number;h:number;parent?:string};
type Node={id:string;name:string;parent:string};
type Perspective={id:string;name:string;nodes:Node[]};
type Relationship={id:string;source:string;target:string;type:string;active:boolean;perspectives:string[];provenance:{perspective:string;drawing:number}[]};
type RelType={id:string;name:string;active:boolean};
type Edge={path:string;arrow?:string;label:number[];source:string;target:string};
type DiagramLayout={bounds:number[];nodes:Record<string,Rect>;edges:Record<string,Edge>};
const refGeometry=geometry as Record<string,DiagramLayout>;
// The supplied PDFs' vector coordinates are layout only. Domain names and edges
// always come from the active reference meta-model, including existing databases.
const logical=new Set(['AEF-LOC-0002','AEF-LOC-0003','AEF-LOC-0039','AEF-LOC-0040','AEF-LOC-0041','CTX-SERVICE','CTX-VALUE-STREAM']);
const boundary=new Set(['AEF-LOC-0001','AEF-LOC-0020']);
const factor=2.4;
function treeLayout(p:Perspective):DiagramLayout{
 const nodes:Record<string,Rect>={};
 const kids=(id:string)=>p.nodes.filter(n=>n.parent===id);
 const measure=(n:Node):{w:number;h:number}=>{
  const children=kids(n.id);if(!children.length)return {w:Math.max(100,n.name.length*5+24),h:45};
  const sizes=children.map(measure),cols=Math.min(3,sizes.length),cellW=Math.max(...sizes.map(s=>s.w)),cellH=Math.max(...sizes.map(s=>s.h));
  return {w:cols*cellW+(cols+1)*32,h:26+Math.ceil(sizes.length/cols)*(cellH+32)+14};
 };
 const place=(n:Node,x:number,y:number)=>{
  const size=measure(n);nodes[n.id]={x,y,...size,parent:n.parent};
  const children=kids(n.id);if(!children.length)return;const sizes=children.map(measure),cols=Math.min(3,sizes.length),cw=Math.max(...sizes.map(s=>s.w)),ch=Math.max(...sizes.map(s=>s.h));
  children.forEach((c,i)=>place(c,x+32+(i%cols)*(cw+32),y+42+Math.floor(i/cols)*(ch+32)));
 };
 let x=36;for(const n of kids('')){place(n,x,38);x+=measure(n).w+56;}
 return {nodes,edges:{},bounds:[0,0,Math.max(140,x),Math.max(100,...Object.values(nodes).map(n=>n.y+n.h+38))]};
}
export function baselineLayout(p:Perspective):DiagramLayout{
 const original=refGeometry[p.id];
 return original&&p.nodes.length===Object.keys(original.nodes).length&&p.nodes.every(n=>original.nodes[n.id]?.parent===n.parent)?original:treeLayout(p);
}
function customEdge(a:Rect,b:Rect,serial:number):Edge{
 const ac=[a.x+a.w/2,a.y+a.h/2],bc=[b.x+b.w/2,b.y+b.h/2];
 if(a===b){const x=a.x+a.w,y=a.y+a.h/2;return {path:`M ${x} ${y-7} C ${x+38} ${y-25} ${x+38} ${y+25} ${x} ${y+7}`,label:[x+29,y],source:'',target:''};}
 const horizontal=Math.abs(bc[0]-ac[0])>Math.abs(bc[1]-ac[1]);
 const sign=horizontal?Math.sign(bc[0]-ac[0]):Math.sign(bc[1]-ac[1]);
 const [sx,sy]=horizontal?[ac[0]+sign*a.w/2,ac[1]]:[ac[0],ac[1]+sign*a.h/2];
 const [tx,ty]=horizontal?[bc[0]-sign*b.w/2,bc[1]]:[bc[0],bc[1]-sign*b.h/2];
 const bend=(serial%5-2)*7,mx=(sx+tx)/2+(horizontal?0:bend),my=(sy+ty)/2+(horizontal?bend:0);
 return {path:`M ${sx} ${sy} C ${horizontal?mx:sx+bend} ${horizontal?sy+bend:my} ${horizontal?mx:tx+bend} ${horizontal?ty+bend:my} ${tx} ${ty}`,label:[mx,my],source:'',target:''};
}
export function ArchnizantDiagram({perspective:p,relationships,types}:{perspective:Perspective;relationships:Relationship[];types:RelType[]}){
 const layout=baselineLayout(p),{bounds,nodes}=layout;
 const width=bounds[2]*factor,height=bounds[3]*factor;
 const {viewport,zoom,setZoom,fit}=useFittedViewport(width,p.id);
 const [selected,S]=useState('');
 const typeById=new Map(types.map(t=>[t.id,t]));
 const visible=relationships.filter(r=>r.active&&r.perspectives.includes(p.id)&&typeById.get(r.type)?.active&&nodes[r.source]&&nodes[r.target]);
 const depth=(n:Node):number=>n.parent?1+depth(p.nodes.find(k=>k.id===n.parent)!):0;
 const ordered=[...p.nodes].sort((a,b)=>depth(a)-depth(b));
 const edges=visible.flatMap((r,i)=>{
  const original=r.provenance.filter(v=>v.perspective===p.id).map(v=>layout.edges[String(v.drawing)]).filter(e=>e&&e.source===r.source&&e.target===r.target);
  return (original.length?original:[customEdge(nodes[r.source],nodes[r.target],i)]).map((e,j)=>({r,e,key:r.id+'-'+j,label:typeById.get(r.type)!.name}));
 });
 const isSelected=(r:Relationship)=>selected===r.id||selected===r.source||selected===r.target;
 return <div className="arp-native" data-arp-perspective={p.id}>
  <div className="arp-zoom"><button className="btn" aria-label="Zoom out" onClick={()=>setZoom(zoom-.15)}>−</button><span>{Math.round(zoom*100)}%</span><button className="btn" aria-label="Zoom in" onClick={()=>setZoom(zoom+.15)}>+</button><button className="btn" onClick={fit}>Fit</button></div>
  <div className="arp-viewport" ref={viewport}>
   <svg width={width*zoom} height={height*zoom} viewBox={bounds.join(' ')} role="img" aria-label={p.name+' baseline perspective'} className="arp-diagram" onClick={()=>S('')}>
    <defs><marker id={'arp-arrow-'+p.id} markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto" markerUnits="userSpaceOnUse"><path d="M 0 0 L 6 3 L 0 6 Z" fill="#9a80ba"/></marker></defs>
    {ordered.map(n=>{const r=nodes[n.id],group=p.nodes.some(c=>c.parent===n.id),tone=boundary.has(n.id)?'boundary':logical.has(n.id)?'logical':'physical';return <g key={n.id} data-arp-domain={n.id} className={'arp-domain '+tone+(selected===n.id?' selected':'')+(group?' group':'')} tabIndex={0} onKeyDown={e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();S(selected===n.id?'':n.id)}}} onClick={e=>{e.stopPropagation();S(selected===n.id?'':n.id)}}><title>{n.name}</title><rect x={r.x} y={r.y} width={r.w} height={r.h} rx={2.8}/></g>})}
    {edges.map(({r,e,key,label})=><g key={key} data-arp-relationship={r.id} data-arp-source={r.source} data-arp-target={r.target} className={'arp-relation '+(selected?(isSelected(r)?'highlight':'dim'):'')} tabIndex={0} onKeyDown={event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();S(selected===r.id?'':r.id)}}} onClick={event=>{event.stopPropagation();S(selected===r.id?'':r.id)}}><title>{[p.nodes.find(n=>n.id===r.source)?.name,label,p.nodes.find(n=>n.id===r.target)?.name].join(' ')}</title><path d={e.path} className="arp-edge-hit"/><path d={e.path} className="arp-edge-line" markerEnd={e.arrow?undefined:'url(#arp-arrow-'+p.id+')'}/>{e.arrow&&<path d={e.arrow} className="arp-edge-arrow"/>}</g>)}
    {ordered.map(n=>{const r=nodes[n.id],group=p.nodes.some(c=>c.parent===n.id),tone=boundary.has(n.id)?'boundary':logical.has(n.id)?'logical':'physical',cy=group?r.y+9:r.y+r.h/2;return <g key={n.id} className={'arp-domain '+tone+(group?' group':'')} pointerEvents="none"><text x={r.x+r.w/2} y={cy+1} textAnchor="middle" className="arp-domain-label">{n.name}</text></g>})}
    {/* Place labels above all connectors, preserving the source positions. */}
    {edges.map(({r,e,key,label})=><g key={key} className={'arp-edge-label '+(selected?(isSelected(r)?'highlight':'dim'):'')} pointerEvents="none"><text x={e.label[0]} y={e.label[1]} textAnchor="middle" dominantBaseline="central">{'«'+label+'»'}</text></g>)}
   </svg>
  </div>
 </div>
}
