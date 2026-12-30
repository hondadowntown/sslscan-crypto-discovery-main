import {useLayoutEffect,useRef,useState} from 'react';

// Fit the available width while preserving vertical scrolling and readable detail.
export const fittedZoom=(viewportWidth:number,diagramWidth:number,padding=0)=>Math.max(.05,Math.min(1,(Math.max(1,viewportWidth-padding))/Math.max(1,diagramWidth)));
export function useFittedViewport(diagramWidth:number,resetKey:string){
 const viewport=useRef<HTMLDivElement>(null);
 const[zoom,setZoom]=useState(1),[automatic,setAutomatic]=useState(true);
 const measure=()=>{const node=viewport.current;if(!node||!node.clientWidth)return;const style=getComputedStyle(node);setZoom(fittedZoom(node.clientWidth,diagramWidth,parseFloat(style.paddingLeft||'0')+parseFloat(style.paddingRight||'0')))};
 useLayoutEffect(()=>{setAutomatic(true);const node=viewport.current;if(node){node.scrollLeft=0;node.scrollTop=0;}measure()},[resetKey]);
 useLayoutEffect(()=>{const node=viewport.current;if(!node||!automatic)return;let frame=0;const resize=()=>{cancelAnimationFrame(frame);frame=requestAnimationFrame(measure)};const observer=new ResizeObserver(resize);observer.observe(node);measure();return()=>{observer.disconnect();cancelAnimationFrame(frame)}},[diagramWidth,automatic,resetKey]);
 const fit=()=>{setAutomatic(true);measure();if(viewport.current)viewport.current.scrollLeft=0;};
 const setManualZoom=(value:number)=>{setAutomatic(false);setZoom(Math.max(.05,Math.min(1.5,value)))};
 return {viewport,zoom,setZoom:setManualZoom,fit,automatic};
}
