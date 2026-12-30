# Propositions d'évolution

Idées repérées dans d'autres produits (cve-sentinel, Dependency-Track, DefectDojo, Snyk, Renovate, Trivy, VulnCheck, Vulners) et qui apporteraient une plus-value à tocsin. Elles sont classées de la plus utile à la moins utile. Rien n'est encore implémenté.

| # | Idée | Inspiration | Intérêt |
| --- | --- | --- | --- |
| 1 | Import de SBOM (CycloneDX / SPDX) pour déclarer les composants | Dependency-Track, Trivy | Plus de saisie manuelle composant par composant ; liste tenue à jour à chaque livraison |
| 2 | Délais de correction par priorité (ex. P1 = 7 j), avec suivi des retards | DefectDojo, Snyk | « 4 en retard » devient un indicateur pilotable par équipe |
| 3 | Historique quotidien des compteurs : évolution du stock ouvert, délai moyen de correction, ancienneté | Dependency-Track, DefectDojo | Voir si le stock baisse, et pas seulement l'état du jour |
| 4 | Export VEX (OpenVEX / CycloneDX) des décisions de triage | Dependency-Track | Réutiliser les « non applicable » dans les scanners et les audits |
| 5 | Signaux d'exploit publics (modèles Nuclei, modules Metasploit, ExploitDB, preuves de concept sur GitHub) | VulnCheck, Vulners | Badge « exploit public » et meilleure priorisation qu'avec le seul EPSS |
| 6 | Score de risque par projet | Dependency-Track | Classer les projets dans le dashboard et la liste des projets |
| 7 | Sources françaises et européennes : avis et alertes du CERT-FR, base européenne de l'ENISA (EUVD) | — | Pertinent en France ; le format de récupération reste à vérifier, le RSS étant exclu |
| 8 | Page « Santé des données » : comparaison mois par mois avec les totaux NVD, part de vulnérabilités avec CVSS, EPSS et éditeur | cve-sentinel | Prouver que la collecte est complète |
| 9 | Webhooks génériques, Slack ou Teams (pas Discord) et notifications du navigateur | cve-sentinel | Alertes ailleurs que par e-mail |
| 10 | Mots-clés surveillés, pour ce qui ne se déclare pas comme composant | cve-sentinel | Couvrir le matériel ou le SaaS |
| 11 | Page « Briefing du jour » imprimable | cve-sentinel | Point quotidien ou réunion d'équipe |

## Petits ajouts

- Dans « Mes composants », afficher sur chaque carte du panneau « À regarder en premier » le composant et le projet concernés.
- Afficher la décision SSVC (Vulnrichment) sur les cartes et l'utiliser dans la priorisation : les champs sont déjà collectés.
- Table d'alias d'éditeurs pour fusionner les noms CNA et CPE qui restent en double après normalisation (ex. « apache » et « apache software foundation »).
