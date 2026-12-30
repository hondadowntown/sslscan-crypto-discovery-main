import configuration from '../../shared/diw-domains.json';
export const LOGICAL_DOMAINS=new Set(configuration.logicalDomains);
export const DOMAIN_PARENTS:Record<string,string>=configuration.parents;
export const domainRepresentation=(domain:string):'Logical'|'Physical'=>LOGICAL_DOMAINS.has(domain)?'Logical':'Physical';
export const domainLabel=(domain:string)=>DOMAIN_PARENTS[domain]?`${DOMAIN_PARENTS[domain]} › ${domain}`:domain;
