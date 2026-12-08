"""Gestionnaire éphémère en mémoire des tâches OCR asynchrones (multi-utilisateurs LAN).

Exécute les traitements OCR CPU-intensifs dans un `ThreadPoolExecutor` dédié afin de
ne jamais bloquer le serveur web pour les autres agents, purge automatiquement les
résultats à expiration (TTL court), borne la taille cumulée des lots et supprime les
PDF temporaires dès la fin du calcul.
"""

from __future__ import annotations

import logging
import re
import secrets
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pseudonymisateur import config
from pseudonymisateur.modeles import DocumentExtrait
from pseudonymisateur.ocr_compilateur import (
    ErreurAnnulationOCR,
    assainir_titre_markdown,
    compiler_pdfs_en_markdown,
    extraire_texte_pdf_scanne,
    ocr_disponible,
)
from pseudonymisateur.securite_fichiers import (
    assainir_nom_fichier,
    calculer_empreinte_sha256_octets,
    valider_fichier_uploade,
)

logger = logging.getLogger(__name__)

StatutJobOCR = Literal["en_attente", "en_cours", "termine", "erreur"]
ModeJobOCR = Literal["compilation", "analyse"]

_PATTERN_JOB_ID = re.compile(r"^[0-9a-f]{32}$")
_PATTERN_SUFFIXE_DOC = re.compile(r"\.(?:pdf|md)$", re.IGNORECASE)
_NB_MAX_LOGS_JOB = 40


def est_job_id_valide(job_id: str) -> bool:
    """Vérifie qu'un identifiant de job respecte le format UUID hexadécimal 32 caractères."""
    return bool(_PATTERN_JOB_ID.fullmatch(job_id))


def _construire_nom_export_markdown(titre: str) -> str:
    """Construit un nom de fichier `.md` sûr sans tronquer les points internes (ex. `v1.2`)."""
    base = _PATTERN_SUFFIXE_DOC.sub("", titre.strip()).strip() or "compilation-ocr"
    return assainir_nom_fichier(f"{base}.md")


@dataclass
class EtatJobOCR:
    """Instantané d'état d'un job OCR en mémoire (zéro donnée sensible dans `logs`)."""

    job_id: str
    mode: ModeJobOCR
    statut: StatutJobOCR
    titre: str
    nom_document: str
    cree_a: float
    expire_a: float
    page_courante: int = 0
    total_pages: int = 0
    logs: list[str] = field(default_factory=list)
    markdown_resultat: str | None = None
    document_extrait: DocumentExtrait | None = None
    activer_filtre_renforce: bool = False
    message_erreur: str | None = None
    annule: bool = False

    @property
    def pourcentage(self) -> int:
        """Retourne l'avancement entier entre 0 et 100 (plafonné à 99 % tant que non terminé)."""
        if self.statut == "termine":
            return 100
        if self.total_pages <= 0:
            return 0
        ratio = int((self.page_courante * 100) / self.total_pages)
        return max(0, min(99, ratio))

    def copie_lecture(self) -> EtatJobOCR:
        """Retourne une copie indépendante utilisable hors verrou."""
        return EtatJobOCR(
            job_id=self.job_id,
            mode=self.mode,
            statut=self.statut,
            titre=self.titre,
            nom_document=self.nom_document,
            cree_a=self.cree_a,
            expire_a=self.expire_a,
            page_courante=self.page_courante,
            total_pages=self.total_pages,
            logs=list(self.logs),
            markdown_resultat=self.markdown_resultat,
            document_extrait=self.document_extrait,
            activer_filtre_renforce=self.activer_filtre_renforce,
            message_erreur=self.message_erreur,
            annule=self.annule,
        )


class GestionnaireJobsOCR:
    """File asynchrone en mémoire pour les jobs OCR avec expiration TTL et bornes RAM."""

    def __init__(
        self,
        max_workers: int | None = None,
        ttl_secondes: int | None = None,
        max_jobs_en_memoire: int | None = None,
    ) -> None:
        self._max_workers = config.OCR_MAX_WORKERS if max_workers is None else max(1, max_workers)
        self._ttl_secondes = (
            config.TTL_JOB_OCR_SECONDES if ttl_secondes is None else max(1, ttl_secondes)
        )
        self._max_jobs = (
            config.OCR_MAX_JOBS_EN_MEMOIRE
            if max_jobs_en_memoire is None
            else max(1, max_jobs_en_memoire)
        )
        self._verrou = threading.Lock()
        self._jobs: dict[str, EtatJobOCR] = {}
        self._executeur = ThreadPoolExecutor(
            max_workers=self._max_workers,
            thread_name_prefix="pseudo-ocr",
        )

    def _purger_expires_verrouille(self, maintenant: float) -> int:
        """Supprime les jobs expirés (à appeler uniquement sous `self._verrou`)."""
        a_supprimer = [
            job_id
            for job_id, job in self._jobs.items()
            if maintenant >= job.expire_a and job.statut in {"termine", "erreur"}
        ]
        for job_id in a_supprimer:
            self._jobs.pop(job_id, None)
        return len(a_supprimer)

    def purger_expires(self) -> int:
        """Purge les jobs expirés et retourne le nombre d'entrées supprimées."""
        with self._verrou:
            return self._purger_expires_verrouille(time.monotonic())

    def _liberer_slot_verrouille(self, maintenant: float) -> None:
        """Garantit qu'un emplacement mémoire est disponible (anti-DoS RAM)."""
        self._purger_expires_verrouille(maintenant)
        if len(self._jobs) < self._max_jobs:
            return

        candidats_termines = sorted(
            (job for job in self._jobs.values() if job.statut in {"termine", "erreur"}),
            key=lambda j: j.cree_a,
        )
        while len(self._jobs) >= self._max_jobs and candidats_termines:
            ancien = candidats_termines.pop(0)
            self._jobs.pop(ancien.job_id, None)

        if len(self._jobs) >= self._max_jobs:
            raise ValueError(
                "Le serveur traite déjà le nombre maximal de documents scannés simultanés. "
                "Veuillez patienter quelques instants avant de relancer."
            )

    def _ajouter_log_verrouille(self, job: EtatJobOCR, message: str) -> None:
        """Ajoute un message technique de progression borné (zéro donnée personnelle)."""
        if not message:
            return
        job.logs.append(message)
        if len(job.logs) > _NB_MAX_LOGS_JOB:
            del job.logs[: len(job.logs) - _NB_MAX_LOGS_JOB]

    def _est_annule(self, job_id: str) -> bool:
        """Indique si un job a été purgé ou annulé pendant son traitement."""
        with self._verrou:
            job = self._jobs.get(job_id)
            return job is None or job.annule

    def _mettre_a_jour_progression(
        self,
        job_id: str,
        page_courante: int,
        total_pages: int,
        message: str,
    ) -> None:
        """Callback thread-safe appelé par le moteur OCR à chaque étape."""
        with self._verrou:
            job = self._jobs.get(job_id)
            if job is None or job.annule:
                return
            job.statut = "en_cours"
            job.page_courante = page_courante
            job.total_pages = total_pages
            self._ajouter_log_verrouille(job, message)

    def _valider_pdf(self, nom_fichier: str, contenu: bytes) -> str:
        """Applique la validation OWASP et s'assure que le fichier est bien un PDF."""
        extension = valider_fichier_uploade(nom_fichier, contenu)
        if extension != ".pdf":
            raise ValueError(
                f"La lecture de documents scannés accepte uniquement des fichiers PDF "
                f"(reçu : {extension})."
            )
        return assainir_nom_fichier(nom_fichier)

    def soumettre_compilation(
        self,
        fichiers_pdf: list[tuple[str, bytes]],
        titre: str,
    ) -> str:
        """Valide les PDF fournis (taille unitaire + cumulée) et lance le job OCR."""
        if not ocr_disponible():
            raise ValueError(
                "Le module de lecture des documents scannés n'est pas disponible "
                "sur ce serveur."
            )
        if not fichiers_pdf:
            raise ValueError("Veuillez sélectionner au moins un fichier PDF scanné.")
        if len(fichiers_pdf) > config.OCR_MAX_PDFS_PAR_JOB:
            raise ValueError(
                f"Trop de fichiers PDF ({len(fichiers_pdf)}). "
                f"Limite autorisée : {config.OCR_MAX_PDFS_PAR_JOB} PDF par compilation."
            )

        pdfs_valides: list[tuple[str, bytes]] = []
        taille_lot = 0
        for nom_brut, octets in fichiers_pdf:
            taille_lot += len(octets)
            if taille_lot > config.OCR_MAX_TAILLE_LOT_OCTETS:
                raise ValueError(
                    f"La taille cumulée des PDF dépasse la limite autorisée "
                    f"({config.OCR_MAX_TAILLE_LOT_MO} Mo par compilation)."
                )
            nom_sain = self._valider_pdf(nom_brut, octets)
            pdfs_valides.append((nom_sain, octets))

        titre_defaut = _PATTERN_SUFFIXE_DOC.sub("", pdfs_valides[0][0]) or "Compilation OCR"
        titre_propre = assainir_titre_markdown(titre) if titre.strip() else titre_defaut
        nom_export = _construire_nom_export_markdown(titre_propre)

        maintenant = time.monotonic()
        job_id = secrets.token_hex(16)
        job = EtatJobOCR(
            job_id=job_id,
            mode="compilation",
            statut="en_attente",
            titre=titre_propre,
            nom_document=nom_export,
            cree_a=maintenant,
            expire_a=maintenant + self._ttl_secondes,
            logs=[f"Tâche créée : {len(pdfs_valides)} fichier(s) PDF en file d'attente."],
        )

        with self._verrou:
            self._liberer_slot_verrouille(maintenant)
            self._jobs[job_id] = job

        self._executeur.submit(self._executer_compilation, job_id, pdfs_valides, titre_propre)
        return job_id

    def _executer_compilation(
        self,
        job_id: str,
        pdfs_valides: list[tuple[str, bytes]],
        titre: str,
    ) -> None:
        """Exécute la compilation OCR dans un dossier temporaire nettoyé dans `finally`."""
        with self._verrou:
            job = self._jobs.get(job_id)
            if job is None or job.annule:
                return
            job.statut = "en_cours"

        termine_proprement = False
        try:
            with tempfile.TemporaryDirectory(prefix="pseudo_job_ocr_") as dossier_tmp:
                chemins: list[tuple[str, Path]] = []
                for idx, (nom_sain, octets) in enumerate(pdfs_valides, start=1):
                    chemin_pdf = Path(dossier_tmp) / f"doc_{idx:03d}_{nom_sain}"
                    chemin_pdf.write_bytes(octets)
                    chemins.append((nom_sain, chemin_pdf))
                # Libère immédiatement les buffers binaires en RAM une fois posés dans `/tmp`.
                pdfs_valides.clear()

                markdown = compiler_pdfs_en_markdown(
                    chemins_pdfs=chemins,
                    titre=titre,
                    callback_progression=lambda p, t, m: self._mettre_a_jour_progression(
                        job_id, p, t, m
                    ),
                    est_annule=lambda: self._est_annule(job_id),
                )

            fin = time.monotonic()
            with self._verrou:
                job = self._jobs.get(job_id)
                if job is not None and not job.annule:
                    job.statut = "termine"
                    job.markdown_resultat = markdown
                    job.expire_a = fin + self._ttl_secondes
                    self._ajouter_log_verrouille(
                        job,
                        f"Extraction terminée ({len(markdown)} caractères générés).",
                    )
            termine_proprement = True
        except ErreurAnnulationOCR:
            logger.info("Job OCR %s interrompu suite à annulation/purge.", job_id[:8])
            termine_proprement = True
        except (ValueError, RuntimeError, OSError) as erreur:
            logger.warning("Échec du job OCR %s : %s", job_id[:8], erreur)
            self._cloturer_erreur(job_id, str(erreur))
            termine_proprement = True
        finally:
            pdfs_valides.clear()
            if not termine_proprement and not self._est_annule(job_id):
                # Garantit qu'aucun job ne reste jamais bloqué en "en_cours" en cas d'imprévu.
                self._garantir_cloture_si_actif(
                    job_id,
                    "Une erreur technique inattendue a interrompu la lecture du document.",
                )

    def soumettre_analyse_scan(
        self,
        nom_fichier: str,
        contenu_pdf: bytes,
        activer_filtre_renforce: bool = False,
    ) -> str:
        """Lance un job OCR sur un PDF scanné unique pour enchaîner sur la revue humaine."""
        if not ocr_disponible():
            raise ValueError(
                "Le module de lecture des documents scannés n'est pas disponible "
                "sur ce serveur."
            )
        nom_sain = self._valider_pdf(nom_fichier, contenu_pdf)
        empreinte = calculer_empreinte_sha256_octets(contenu_pdf)

        maintenant = time.monotonic()
        job_id = secrets.token_hex(16)
        job = EtatJobOCR(
            job_id=job_id,
            mode="analyse",
            statut="en_attente",
            titre=nom_sain,
            nom_document=nom_sain,
            cree_a=maintenant,
            expire_a=maintenant + self._ttl_secondes,
            activer_filtre_renforce=activer_filtre_renforce,
            logs=[f"Lecture automatique lancée pour « {nom_sain} »..."],
        )

        with self._verrou:
            self._liberer_slot_verrouille(maintenant)
            self._jobs[job_id] = job

        self._executeur.submit(
            self._executer_analyse_scan,
            job_id,
            nom_sain,
            contenu_pdf,
            empreinte,
        )
        return job_id

    def _executer_analyse_scan(
        self,
        job_id: str,
        nom_sain: str,
        contenu_pdf: bytes,
        empreinte: str,
    ) -> None:
        """Exécute l'OCR d'un PDF scanné et prépare son `DocumentExtrait`."""
        with self._verrou:
            job = self._jobs.get(job_id)
            if job is None or job.annule:
                return
            job.statut = "en_cours"

        termine_proprement = False
        try:
            with tempfile.TemporaryDirectory(prefix="pseudo_scan_") as dossier_tmp:
                chemin_pdf = Path(dossier_tmp) / nom_sain
                chemin_pdf.write_bytes(contenu_pdf)
                texte_ocr = extraire_texte_pdf_scanne(
                    chemin_pdf,
                    callback_progression=lambda p, t, m: self._mettre_a_jour_progression(
                        job_id, p, t, m
                    ),
                    est_annule=lambda: self._est_annule(job_id),
                )

            document = DocumentExtrait(
                nom_fichier=nom_sain,
                format_source="pdf_scan",
                empreinte_sha256=empreinte,
                texte=texte_ocr,
                est_scan=False,
            )
            fin = time.monotonic()
            with self._verrou:
                job = self._jobs.get(job_id)
                if job is not None and not job.annule:
                    job.statut = "termine"
                    job.document_extrait = document
                    job.markdown_resultat = texte_ocr
                    job.expire_a = fin + self._ttl_secondes
                    self._ajouter_log_verrouille(
                        job,
                        "Lecture terminée : passage automatique à l'étape de vérification.",
                    )
            termine_proprement = True
        except ErreurAnnulationOCR:
            logger.info("OCR automatique %s interrompu suite à annulation.", job_id[:8])
            termine_proprement = True
        except (ValueError, RuntimeError, OSError) as erreur:
            logger.warning("Échec de l'OCR automatique %s : %s", job_id[:8], erreur)
            self._cloturer_erreur(job_id, str(erreur))
            termine_proprement = True
        finally:
            if not termine_proprement and not self._est_annule(job_id):
                self._garantir_cloture_si_actif(
                    job_id,
                    "Une erreur technique inattendue a interrompu la lecture automatique.",
                )

    def _garantir_cloture_si_actif(self, job_id: str, message: str) -> None:
        """Passe en erreur un job resté actif après une sortie anormale du bloc `try`."""
        with self._verrou:
            job = self._jobs.get(job_id)
            if job is None or job.annule or job.statut in {"termine", "erreur"}:
                return
        self._cloturer_erreur(job_id, message)

    def _cloturer_erreur(self, job_id: str, message: str) -> None:
        """Passe un job en état d'erreur avec TTL d'expiration court."""
        fin = time.monotonic()
        with self._verrou:
            job = self._jobs.get(job_id)
            if job is None or job.annule:
                return
            job.statut = "erreur"
            job.message_erreur = message
            job.expire_a = fin + min(self._ttl_secondes, 300)
            self._ajouter_log_verrouille(job, f"Erreur : {message}")

    def obtenir_job(self, job_id: str) -> EtatJobOCR | None:
        """Retourne un instantané thread-safe d'un job existant et non expiré."""
        if not est_job_id_valide(job_id):
            return None
        maintenant = time.monotonic()
        with self._verrou:
            self._purger_expires_verrouille(maintenant)
            job = self._jobs.get(job_id)
            if job is None or job.annule:
                return None
            return job.copie_lecture()

    def supprimer_job(self, job_id: str) -> bool:
        """Efface immédiatement un job de la mémoire vive et demande son arrêt s'il tourne."""
        if not est_job_id_valide(job_id):
            return False
        with self._verrou:
            job = self._jobs.pop(job_id, None)
            if job is None:
                return False
            job.annule = True
            return True

    def fermer(self) -> None:
        """Arrête proprement le pool de workers sans bloquer la fermeture de l'application."""
        with self._verrou:
            for job in self._jobs.values():
                job.annule = True
            self._jobs.clear()
        self._executeur.shutdown(wait=False, cancel_futures=True)
