// ArchiMate 3.2 element catalogue. Junctions are relationship connectors, not these 60 elements.
import {readFileSync} from 'node:fs';

export const TYPE_GROUPS = {
  'Business': ['BusinessActor', 'BusinessRole', 'BusinessCollaboration', 'BusinessInterface', 'BusinessProcess', 'BusinessFunction', 'BusinessInteraction', 'BusinessEvent', 'BusinessService', 'BusinessObject', 'Contract', 'Representation', 'Product'],
  'Application': ['ApplicationComponent', 'ApplicationCollaboration', 'ApplicationInterface', 'ApplicationFunction', 'ApplicationInteraction', 'ApplicationProcess', 'ApplicationEvent', 'ApplicationService', 'DataObject'],
  'Technology': ['Node', 'Device', 'SystemSoftware', 'TechnologyCollaboration', 'TechnologyInterface', 'Path', 'CommunicationNetwork', 'TechnologyFunction', 'TechnologyProcess', 'TechnologyInteraction', 'TechnologyEvent', 'TechnologyService', 'Artifact'],
  'Physical': ['Equipment', 'Facility', 'DistributionNetwork', 'Material'],
  'Motivation': ['Stakeholder', 'Driver', 'Assessment', 'Goal', 'Outcome', 'Principle', 'Requirement', 'Constraint', 'Meaning', 'Value'],
  'Strategy': ['Resource', 'Capability', 'CourseOfAction', 'ValueStream'],
  'Implementation & migration': ['WorkPackage', 'Deliverable', 'ImplementationEvent', 'Plateau', 'Gap'],
  'Composite': ['Grouping', 'Location'],
};
export const TYPES = Object.values(TYPE_GROUPS).flat();
export const TYPE_GROUP = Object.fromEntries(Object.entries(TYPE_GROUPS).flatMap(([g, types]) => types.map(t => [t, g])));

const LAYER_ROWS = {'Motivation': 0, 'Strategy': 1, 'Business': 2, 'Application': 3, 'Technology': 5, 'Physical': 6, 'Implementation & migration': 7, 'Composite': 8};
export const layerRow = kind => (kind === 'DataObject' ? 4 : LAYER_ROWS[TYPE_GROUP[kind]]);

// Shared DIW taxonomy: representation belongs to the domain, not to an element override.
const configuration = JSON.parse(readFileSync(new URL('../shared/diw-domains.json', import.meta.url), 'utf8'));
export const LOGICAL_DOMAINS = new Set(configuration.logicalDomains);
export const DOMAIN_PARENTS = configuration.parents;
export const domainSide = e => (LOGICAL_DOMAINS.has(e.domain) ? 'Logical' : 'Physical');
