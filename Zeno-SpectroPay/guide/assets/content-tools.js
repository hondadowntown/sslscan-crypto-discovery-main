/* All content lives in plain script files so file:// needs no fetch or server. */
window.ZENO={chapters:[],add(id,title,articles){this.chapters.push({id,title,articles})}};
window.G={
 esc:s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),
 table:(headers,rows)=>'<div class="table-wrap"><table><thead><tr>'+headers.map(h=>'<th>'+h+'</th>').join('')+'</tr></thead><tbody>'+rows.map(r=>'<tr>'+r.map(c=>'<td>'+c+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>',
 call:(title,content,kind='')=>'<aside class="callout '+kind+'"><strong>'+title+'</strong><p>'+content+'</p></aside>',
 detail:(title,html)=>'<details class="technical"><summary>'+title+'</summary>'+html+'</details>',
 code:o=>'<pre><code>'+G.esc(typeof o==='string'?o:JSON.stringify(o,null,2))+'</code></pre>',
 flow:items=>'<div class="diagram">'+items.map((x,i)=>(i?'<span class="arrow" aria-hidden="true">›</span>':'')+'<div class="node"><b>'+x[0]+'</b><small>'+x[1]+'</small></div>').join('')+'</div>',
 term:(id,label)=>'<a class="term" href="#glossary/'+id+'">'+label+'</a>',
 tiles:items=>'<div class="tiles">'+items.map(x=>'<a class="tile" href="#'+x[0]+'"><b>'+x[1]+'</b><span>'+x[2]+'</span></a>').join('')+'</div>',
 fig:(file,caption)=>'<figure><img src="assets/images/'+file+'" alt="'+G.esc(caption)+'" loading="lazy"><figcaption>'+caption+'</figcaption></figure>'
};
