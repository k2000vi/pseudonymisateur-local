"""Modèles de données Pydantic v2 du pseudonymisateur local."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field, StringConstraints, field_validator, model_validator

FormatSource = Literal["texte", "pdf", "pdf_scan", "docx", "odt", "xlsx", "ods", "csv"]
SourceEntite = Literal["auto", "colonne", "manuel"]

# Types réutilisables avec validation stricte des entrées
EmpreinteSha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
TexteNonVide = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class EntiteSensible(BaseModel):
    """Représente une occurrence d'entité sensible repérée dans un texte."""

    type_entite: TexteNonVide = Field(..., description="Catégorie de l'entité détectée.")
    # On ne strippe pas valeur_originale pour préserver l'alignement exact avec les index.
    valeur_originale: str = Field(..., min_length=1, description="Valeur brute repérée.")
    placeholder: str = Field(
        default="",
        description="Balise neutre attribuée après déduplication (ex. [[EMAIL_001]]).",
    )
    position_debut: int = Field(..., ge=0, description="Index de début dans le texte.")
    position_fin: int = Field(..., ge=1, description="Index de fin (exclusif) dans le texte.")
    source: SourceEntite = Field(
        default="auto",
        description="Origine de la détection : regex auto, colonne tableur ou terme manuel.",
    )

    @field_validator("valeur_originale")
    @classmethod
    def verifier_valeur_non_blanche(cls, valeur: str) -> str:
        """Rejette une entité composée uniquement d'espaces."""
        if not valeur.strip():
            raise ValueError("La valeur originale d'une entité ne peut pas être vide.")
        return valeur

    @model_validator(mode="after")
    def verifier_positions(self) -> EntiteSensible:
        """Garantit que l'intervalle de caractères est strictement valide."""
        if self.position_fin <= self.position_debut:
            raise ValueError(
                "La position de fin d'une entité doit être strictement supérieure "
                "à sa position de début."
            )
        return self


class DocumentExtrait(BaseModel):
    """Représente le contenu extrait d'un fichier bureautique, PDF ou texte collé."""

    nom_fichier: TexteNonVide = Field(..., description="Nom assaini du document source.")
    format_source: FormatSource = Field(..., description="Format technique détecté.")
    empreinte_sha256: EmpreinteSha256 = Field(
        ...,
        description="Empreinte SHA-256 hexadécimale minuscule du contenu source.",
    )
    texte: str = Field(default="", description="Contenu textuel ou Markdown extrait.")
    est_scan: bool = Field(
        default=False,
        description="Vrai si un PDF contient trop peu de texte natif et nécessite un OCR.",
    )
    colonnes_tableur: list[str] | None = Field(
        default=None,
        description="En-têtes de colonnes pour les fichiers .xlsx, .ods ou .csv.",
    )
    lignes_tableur: list[dict[str, str]] | None = Field(
        default=None,
        description="Lignes structurées (colonne -> valeur texte) pour le mode tableur.",
    )

    @model_validator(mode="after")
    def verifier_coherence_document(self) -> DocumentExtrait:
        """Vérifie la cohérence entre les métadonnées scan/tableur et le format source."""
        if self.est_scan and self.format_source != "pdf_scan":
            raise ValueError(
                "Un document marqué comme scan (est_scan=True) doit avoir "
                "format_source='pdf_scan'."
            )
        if self.lignes_tableur is not None and not self.colonnes_tableur:
            raise ValueError(
                "Des lignes de tableur ne peuvent pas être fournies sans colonnes_tableur."
            )
        return self


class MappingPseudonymisation(BaseModel):
    """Table de correspondance réversible destinée à être chiffrée localement."""

    version: str = Field(default="1.0", description="Version du schéma de mapping.")
    date_creation: datetime = Field(..., description="Horodatage UTC de création du mapping.")
    empreinte_document: EmpreinteSha256 = Field(
        ...,
        description="Empreinte SHA-256 du document source.",
    )
    nom_document: TexteNonVide = Field(..., description="Nom assaini du document source.")
    entites: dict[str, str] = Field(
        default_factory=dict,
        description="Correspondance placeholder -> valeur originale.",
    )


class ResultatPseudonymisation(BaseModel):
    """Sortie complète d'une opération de pseudonymisation."""

    texte_pseudonymise: str = Field(..., description="Texte prêt à être copié vers une IA cloud.")
    mapping_chiffre: bytes = Field(
        ...,
        description="Blob binaire chiffré (sel 16 octets en préfixe + jeton Fernet).",
    )
    nombre_placeholders: int = Field(..., ge=0, description="Nombre de placeholders distincts.")
    categories_detectees: list[str] = Field(
        default_factory=list,
        description="Liste triée des catégories d'entités pseudonymisées.",
    )
    entites_uniques: dict[str, tuple[str, str]] = Field(
        default_factory=dict,
        description="Récapitulatif local : valeur originale -> (type_entite, placeholder).",
    )
    empreinte_document: EmpreinteSha256 = Field(
        ...,
        description="Empreinte SHA-256 du document source.",
    )
    nom_document: TexteNonVide = Field(..., description="Nom assaini du document source.")
    texte_reference_chiffre: bytes = Field(
        default=b"",
        description=(
            "Texte source compressé et chiffré avec la même clé Fernet (hors tableurs) "
            "pour permettre la comparaison des modifications à l'étape 4."
        ),
    )


class ResultatRestauration(BaseModel):
    """Sortie d'une restauration de réponse IA avec statistiques de contrôle."""

    texte_restaure: str = Field(..., description="Texte final avec valeurs originales restaurées.")
    placeholders_total: int = Field(
        ...,
        ge=0,
        description="Nombre total de placeholders présents dans le mapping chiffré.",
    )
    placeholders_restaures: int = Field(
        ...,
        ge=0,
        description="Nombre de placeholders distincts effectivement remplacés.",
    )
    placeholders_non_utilises: list[str] = Field(
        default_factory=list,
        description="Placeholders du mapping absents de la réponse de l'IA.",
    )
    placeholders_inconnus: list[str] = Field(
        default_factory=list,
        description="Balises [[...]] trouvées dans la réponse mais absentes du mapping.",
    )
    plages_restaurees: list[tuple[int, int, str]] = Field(
        default_factory=list,
        description=(
            "Intervalles exacts (debut, fin, type_entite) des valeurs réinjectées "
            "dans texte_restaure pour le surlignage visuel."
        ),
    )

    @model_validator(mode="after")
    def verifier_compteurs(self) -> ResultatRestauration:
        """Garantit que le nombre de placeholders restaurés n'excède pas le total du mapping."""
        if self.placeholders_restaures > self.placeholders_total:
            raise ValueError(
                "Le nombre de placeholders restaurés ne peut pas dépasser placeholders_total."
            )
        return self


class RapportRGPD(BaseModel):
    """Fiche de traçabilité RGPD sans aucune donnée personnelle originale."""

    reference: TexteNonVide = Field(..., description="Identifiant unique de la fiche.")
    date_traitement: datetime = Field(..., description="Date et heure UTC du traitement.")
    responsable_traitement: TexteNonVide = Field(
        ...,
        description="Entité ou agent responsable du traitement.",
    )
    document_source: TexteNonVide = Field(..., description="Nom assaini du document traité.")
    empreinte_document: EmpreinteSha256 = Field(
        ...,
        description="Empreinte SHA-256 du document source.",
    )
    finalite: TexteNonVide = Field(..., description="Finalité déclarée du traitement.")
    categories_donnees: list[str] = Field(
        default_factory=list,
        description="Catégories d'entités pseudonymisées (sans aucune valeur).",
    )
    mesures_techniques: list[str] = Field(
        default_factory=list,
        description="Mesures techniques et organisationnelles appliquées.",
    )
    base_legale: TexteNonVide = Field(..., description="Base légale indicative.")
    nombre_placeholders: int = Field(..., ge=0, description="Nombre de balises générées.")
    avertissement_conformite: TexteNonVide = Field(
        ...,
        description=(
            "Rappel sur la distinction pseudonymisation/anonymisation et les quasi-identifiants."
        ),
    )
