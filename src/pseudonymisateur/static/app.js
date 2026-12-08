/* Interactions locales sans ressource externe - Pseudonymisateur Local */
document.addEventListener("DOMContentLoaded", () => {
  const CLE_SERVICE_MEMO = "pseudo_service_defaut";
  // 64 mots exactement (6 bits/mot sans biais modulo via & 63) + 32 caractères sans ambiguïté (5 bits/car via & 31)
  const MOTS_PHRASE = [
    "Montagne", "Glacier", "Alpage", "Riviere", "Bastide", "Chene", "Vallee", "Colline",
    "Soleil", "Source", "Pont", "Pierre", "Moulin", "Foret", "Jardin", "Lande",
    "Coteau", "Rocher", "Plaine", "Sentier", "Ruisseau", "Nuage", "Brise", "Aurore",
    "Cedre", "Tilleul", "Erable", "Saule", "Peuplier", "Noyer", "Verger", "Prairie",
    "Falaise", "Clairiere", "Cascade", "Etang", "Bocage", "Hameau", "Village", "Clocher",
    "Portail", "Arche", "Lanterne", "Boussole", "Horizon", "Saison", "Printemps", "Automne",
    "Etoile", "Comete", "Lune", "Phare", "Voile", "Navire", "Ancre", "Rivage",
    "Galet", "Sable", "Granit", "Ardoise", "Quartz", "Ambre", "Cobalt", "Azur",
  ];
  const ALPHABET_CODE = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

  // Clé cryptographique éphémère en mémoire vive uniquement (mode aller-retour rapide).
  // Jamais écrite dans le DOM, ni dans localStorage / sessionStorage.
  let cleSessionRapide = null;
  let selectionCourante = "";
  let etapeAffichee = 1;
  let etapeMaxAtteinte = 1;
  let parcoursTermine = false;
  const timersPollingOcr = new Map();
  const jetonsPollingOcr = new Map();

  const genererCleAleatoire = (nbOctets = 32) => {
    const octets = new Uint8Array(nbOctets);
    window.crypto.getRandomValues(octets);
    let binaire = "";
    octets.forEach((b) => {
      binaire += String.fromCharCode(b);
    });
    return window.btoa(binaire).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  // 5 mots parmi 64 (30 bits) + 6 caractères parmi 32 (30 bits) = 60 bits d'entropie sans biais modulo.
  const genererPhraseSecrete = () => {
    const rand = new Uint8Array(11);
    window.crypto.getRandomValues(rand);
    const mots = [0, 1, 2, 3, 4].map((i) => MOTS_PHRASE[rand[i] & 63]);
    let suffixe = "";
    for (let i = 5; i < 11; i += 1) {
      suffixe += ALPHABET_CODE[rand[i] & 31];
    }
    return `${mots.join("-")}-${suffixe}`;
  };

  const preparerHtmlPourWord = (elementApercu) => {
    // Nettoyage des surlignages visuels sur un clone (zéro impact sur l'écran et zéro fond coloré dans Word).
    const clone = elementApercu.cloneNode(true);
    if (clone instanceof HTMLElement) {
      clone.querySelectorAll("mark.donnee-restauree").forEach((marque) => {
        marque.replaceWith(...marque.childNodes);
      });
    }
    const htmlSource = clone instanceof HTMLElement ? clone.innerHTML : elementApercu.innerHTML;
    // Injection sur la chaîne sérialisée uniquement (aucun style inline sur le DOM -> 0 erreur CSP).
    const styleTable =
      ' style="border-collapse:collapse;width:100%;font-family:Segoe UI,Calibri,sans-serif;font-size:11pt;"';
    const styleTh =
      ' style="border:1px solid #bfd0e2;background-color:#f0f9ff;color:#0f294a;padding:6px 8px;text-align:left;font-weight:bold;"';
    const styleTd =
      ' style="border:1px solid #dce5f0;padding:6px 8px;text-align:left;vertical-align:top;"';
    const htmlEnrichi = htmlSource
      .replace(/<table\b([^>]*)>/gi, `<table$1${styleTable}>`)
      .replace(/<th\b([^>]*)>/gi, `<th$1${styleTh}>`)
      .replace(/<td\b([^>]*)>/gi, `<td$1${styleTd}>`);
    return (
      '<div style="font-family:Segoe UI,Calibri,sans-serif;font-size:11pt;color:#1b2435;line-height:1.5;">' +
      htmlEnrichi +
      "</div>"
    );
  };

  const confirmerCopieBouton = (bouton, libelleOk = "Copié ✓") => {
    const original = bouton.innerHTML;
    bouton.textContent = libelleOk;
    bouton.classList.add("btn-copie-ok");
    setTimeout(() => {
      bouton.innerHTML = original;
      bouton.classList.remove("btn-copie-ok");
    }, 1800);
  };

  const formaterTaille = (octets) => {
    if (octets < 1024) return `${octets} o`;
    if (octets < 1024 * 1024) return `${(octets / 1024).toFixed(1)} Ko`;
    return `${(octets / (1024 * 1024)).toFixed(2)} Mo`;
  };

  const mettreAJourFrise = () => {
    document.querySelectorAll("#frise-etapes [data-etape]").forEach((item) => {
      const num = Number(item.getAttribute("data-etape"));
      const cercle = item.querySelector(".etape-cercle");
      const estActive = num === etapeAffichee;
      const estDebloquee = num <= etapeMaxAtteinte;
      const estTerminee = parcoursTermine ? estDebloquee : num < etapeAffichee;

      if (item instanceof HTMLButtonElement) {
        item.disabled = !estDebloquee;
      }
      item.classList.toggle("active", estActive);
      item.classList.toggle("terminee", estTerminee);
      item.classList.toggle("accessible", estDebloquee && !estActive);
      if (estActive) {
        item.setAttribute("aria-current", "step");
      } else {
        item.removeAttribute("aria-current");
      }
      if (cercle) cercle.textContent = estTerminee ? "✓" : String(num);
    });
  };

  const arreterPollingOcr = (conteneur) => {
    if (!conteneur) return;
    const cle = conteneur.id || "default";
    const ancienTimer = timersPollingOcr.get(cle);
    if (ancienTimer) {
      window.clearTimeout(ancienTimer);
      timersPollingOcr.delete(cle);
    }
    jetonsPollingOcr.set(cle, (jetonsPollingOcr.get(cle) || 0) + 1);
  };

  const activerOnglet = (idPanneau) => {
    if (!idPanneau) return;
    document.querySelectorAll("[data-onglet]").forEach((b) => {
      b.classList.toggle("actif", b.getAttribute("data-onglet") === idPanneau);
    });
    document.querySelectorAll(".panneau").forEach((p) => {
      p.classList.toggle("actif", p.id === idPanneau);
    });
  };

  const viderAlerteParcours = () => {
    const zoneAlerte = document.getElementById("zone-alerte-parcours");
    if (zoneAlerte) {
      arreterPollingOcr(zoneAlerte);
      zoneAlerte.innerHTML = "";
    }
  };

  const afficherEtape = (numEtape, scrollerHaut = true) => {
    const cible = Math.max(1, Math.min(numEtape, etapeMaxAtteinte));
    etapeAffichee = cible;
    viderAlerteParcours();

    document.querySelectorAll("#panneau-pseudo .ecran-etape").forEach((ecran) => {
      const num = Number(ecran.getAttribute("data-ecran-etape"));
      ecran.classList.toggle("actif", num === cible);
    });
    mettreAJourFrise();

    if (scrollerHaut) {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  };

  const reinitialiserParcours = () => {
    cleSessionRapide = null;
    selectionCourante = "";
    const formAnalyser = document.getElementById("form-analyser");
    if (formAnalyser instanceof HTMLFormElement) {
      formAnalyser.reset();
    }
    actualiserDropzone("fichier");
    const zoneRevue = document.getElementById("zone-revue");
    const zoneResultat = document.getElementById("zone-resultat-pseudo");
    if (zoneRevue) zoneRevue.innerHTML = "";
    if (zoneResultat) zoneResultat.innerHTML = "";
    etapeMaxAtteinte = 1;
    parcoursTermine = false;
    afficherEtape(1, true);
  };

  const actualiserDropzone = (idChamp) => {
    const input = document.getElementById(idChamp);
    const carte = document.querySelector(`[data-fichier-carte="${idChamp}"]`);
    const nomEl = document.querySelector(`[data-fichier-nom="${idChamp}"]`);
    const tailleEl = document.querySelector(`[data-fichier-taille="${idChamp}"]`);
    if (!input || !carte || !nomEl || !tailleEl) return;

    const fichiers = input.files ? Array.from(input.files) : [];
    if (fichiers.length === 1) {
      nomEl.textContent = fichiers[0].name;
      tailleEl.textContent = formaterTaille(fichiers[0].size);
      carte.classList.remove("cache");
    } else if (fichiers.length > 1) {
      const tailleTotale = fichiers.reduce((acc, f) => acc + f.size, 0);
      const apercuNoms = fichiers
        .slice(0, 2)
        .map((f) => f.name)
        .join(", ");
      const suite = fichiers.length > 2 ? ` (+${fichiers.length - 2})` : "";
      nomEl.textContent = `${fichiers.length} fichiers PDF : ${apercuNoms}${suite}`;
      tailleEl.textContent = formaterTaille(tailleTotale);
      carte.classList.remove("cache");
    } else {
      nomEl.textContent = "";
      tailleEl.textContent = "";
      carte.classList.add("cache");
    }
  };

  // Synchronise pastilles de l'aperçu document <-> checkboxes <-> compteur
  const synchroniserPastillesEtCompteur = () => {
    const cases = Array.from(document.querySelectorAll('input[name="entites_conservees"]'));
    const actives = new Set(cases.filter((cb) => cb.checked).map((cb) => cb.value));

    document.querySelectorAll(".surligne-entite[data-valeur-entite]").forEach((pastille) => {
      const val = pastille.getAttribute("data-valeur-entite") || "";
      const estActive = actives.has(val);
      pastille.classList.toggle("exclue", !estActive);
      pastille.setAttribute("aria-pressed", String(estActive));
    });

    const compteur = document.getElementById("compteur-entites-actives");
    if (compteur) {
      compteur.textContent = `${actives.size} / ${cases.length} donnée(s) masquée(s)`;
    }
  };

  // Filtre la table Liste à cocher (Étape 2) par recherche texte et catégorie
  const appliquerFiltresEntites = () => {
    const champRech = document.getElementById("filtre-recherche-entites");
    const selectCat = document.getElementById("filtre-categorie-entites");
    const compteur = document.getElementById("compteur-lignes-filtrees");
    const lignes = document.querySelectorAll("tr.ligne-entite-revue");
    if (lignes.length === 0) return;

    const terme =
      champRech instanceof HTMLInputElement ? champRech.value.trim().toLowerCase() : "";
    const cat = selectCat instanceof HTMLSelectElement ? selectCat.value : "";
    let visibles = 0;

    lignes.forEach((tr) => {
      const catLigne = tr.getAttribute("data-entite-cat") || "";
      const txtLigne = tr.getAttribute("data-entite-texte") || "";
      const okCat = !cat || catLigne === cat;
      const okTxt = !terme || txtLigne.includes(terme);
      const afficher = okCat && okTxt;
      tr.classList.toggle("cache", !afficher);
      if (afficher) visibles += 1;
    });

    if (compteur) {
      compteur.textContent =
        visibles === lignes.length
          ? `${lignes.length} valeur(s)`
          : `${visibles} / ${lignes.length} affichée(s)`;
    }
  };

  // Synchronise une colonne de l'aperçu Excel <-> sa puce checkbox
  const synchroniserColonneTableur = (idxCol, estMasquee) => {
    const cb = document.querySelector(`input[data-colonne-checkbox="${idxCol}"]`);
    if (cb instanceof HTMLInputElement) cb.checked = estMasquee;

    const th = document.querySelector(`[data-colonne-toggle="${idxCol}"]`);
    if (th) {
      th.classList.toggle("colonne-masquee", estMasquee);
      th.setAttribute("aria-pressed", String(estMasquee));
      const etat = th.querySelector(".th-colonne-etat");
      if (etat) etat.textContent = estMasquee ? "Masquée" : "Masquer";
    }

    document
      .querySelectorAll(`td[data-colonne-index="${idxCol}"]`)
      .forEach((td) => td.classList.toggle("colonne-masquee", estMasquee));
  };

  // Synchronise les puces visuelles de termes manuels avec le textarea #termes_manuels
  const synchroniserPucesManuels = () => {
    const zone = document.getElementById("termes_manuels");
    const conteneur = document.getElementById("liste-puces-manuels");
    if (!(zone instanceof HTMLTextAreaElement) || !conteneur) return;

    const lignes = zone.value
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);

    conteneur.innerHTML = "";
    if (lignes.length === 0) {
      conteneur.classList.add("cache");
      return;
    }
    conteneur.classList.remove("cache");
    lignes.forEach((terme) => {
      const puce = document.createElement("span");
      puce.className = "puce-terme-manuel";
      const texte = document.createElement("span");
      texte.textContent = terme;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-retirer-manuel";
      btn.textContent = "×";
      btn.setAttribute("data-retirer-manuel", terme);
      btn.setAttribute("aria-label", `Retirer ${terme}`);
      puce.append(texte, btn);
      conteneur.appendChild(puce);
    });
  };

  // Applique le mode clé (aller-retour rapide vs fichier .mapping.enc) à l'étape 2
  const synchroniserModeCle = (mode) => {
    const estFichier = mode === "fichier";
    const blocMdp = document.getElementById("bloc-mdp-fichier");
    const inputMdp = document.getElementById("mot_de_passe");
    if (blocMdp) blocMdp.classList.toggle("cache", !estFichier);
    if (inputMdp instanceof HTMLInputElement) {
      inputMdp.required = estFichier;
    }
    document.querySelectorAll("[data-carte-mode-cle]").forEach((carte) => {
      carte.classList.toggle("active", carte.getAttribute("data-carte-mode-cle") === mode);
    });
  };

  const initialiserEtape2 = () => {
    const inputResp = document.getElementById("responsable");
    const caseMemo = document.getElementById("memoriser_service");
    if (inputResp instanceof HTMLInputElement) {
      try {
        const serviceSauve = window.localStorage.getItem(CLE_SERVICE_MEMO);
        if (serviceSauve) {
          inputResp.value = serviceSauve;
          if (caseMemo instanceof HTMLInputElement) caseMemo.checked = true;
        }
      } catch {
        // Aucun accès localStorage.
      }
    }
    synchroniserModeCle("rapide");
    synchroniserPastillesEtCompteur();
    synchroniserPucesManuels();
  };

  const evaluerSelectionApercu = (evenement) => {
    // Ne pas effacer la sélection lorsque l'utilisateur clique sur la barre d'action elle-même.
    if (
      evenement &&
      evenement.target instanceof Element &&
      evenement.target.closest("#barre-selection-manuel")
    ) {
      return;
    }

    const feuille = document.getElementById("feuille-apercu-source");
    const barre = document.getElementById("barre-selection-manuel");
    const cibleTexte = document.getElementById("texte-selection-apercu");
    if (!feuille || !barre || !cibleTexte) return;

    const sel = window.getSelection();
    if (!sel || sel.isCollapsed || sel.rangeCount === 0) {
      selectionCourante = "";
      barre.classList.add("cache");
      return;
    }
    const ancreDansFeuille =
      feuille.contains(sel.anchorNode) && feuille.contains(sel.focusNode);
    if (!ancreDansFeuille) {
      selectionCourante = "";
      barre.classList.add("cache");
      return;
    }
    const extrait = sel.toString().replace(/\s+/g, " ").trim();
    if (extrait.length < 2 || extrait.length > 120) {
      selectionCourante = "";
      barre.classList.add("cache");
      return;
    }
    selectionCourante = extrait;
    cibleTexte.textContent = `« ${extrait} »`;
    barre.classList.remove("cache");
  };

  document.addEventListener("mousedown", (evenement) => {
    if (
      evenement.target instanceof Element &&
      evenement.target.closest("[data-ajouter-selection]")
    ) {
      evenement.preventDefault();
    }
  });
  document.addEventListener("mouseup", evaluerSelectionApercu);
  document.addEventListener("keyup", evaluerSelectionApercu);

  // Zones de dépôt (changement de fichier + glisser-déposer)
  document.querySelectorAll("[data-dropzone]").forEach((zone) => {
    const idChamp = zone.getAttribute("data-dropzone");
    const input = idChamp ? document.getElementById(idChamp) : null;
    if (!idChamp || !input) return;

    input.addEventListener("change", () => {
      actualiserDropzone(idChamp);
      if (idChamp === "fichier") viderAlerteParcours();
    });

    ["dragenter", "dragover"].forEach((evt) => {
      zone.addEventListener(evt, (e) => {
        e.preventDefault();
        zone.classList.add("drag-over");
      });
    });

    ["dragleave", "drop"].forEach((evt) => {
      zone.addEventListener(evt, () => {
        zone.classList.remove("drag-over");
      });
    });

    zone.addEventListener("drop", (e) => {
      e.preventDefault();
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        const dt = new DataTransfer();
        if (input instanceof HTMLInputElement && input.multiple) {
          Array.from(e.dataTransfer.files).forEach((f) => dt.items.add(f));
        } else {
          dt.items.add(e.dataTransfer.files[0]);
        }
        input.files = dt.files;
        actualiserDropzone(idChamp);
        if (idChamp === "fichier") viderAlerteParcours();
      }
    });
  });

  // Navigation entre les espaces principaux
  document.querySelectorAll("[data-onglet]").forEach((bouton) => {
    bouton.addEventListener("click", () => {
      activerOnglet(bouton.getAttribute("data-onglet"));
    });
  });

  const afficherRevueEtape2 = (html) => {
    const zoneRevue = document.getElementById("zone-revue");
    if (!zoneRevue) return;
    cleSessionRapide = null;
    zoneRevue.innerHTML = html;
    const ancienResultat = document.querySelector("#zone-resultat-pseudo");
    if (ancienResultat) ancienResultat.innerHTML = "";
    initialiserEtape2();
    etapeMaxAtteinte = 2;
    parcoursTermine = false;
    afficherEtape(2, true);
  };

  const planifierPollingOcr = (conteneur) => {
    if (!conteneur) return;
    arreterPollingOcr(conteneur);
    const elementPoll = conteneur.querySelector("[data-ocr-poll]");
    if (!elementPoll) return;

    const urlStatut = elementPoll.getAttribute("data-ocr-poll");
    if (!urlStatut) return;

    const cle = conteneur.id || "default";
    const jeton = jetonsPollingOcr.get(cle) || 0;

    const executerPoll = async () => {
      if ((jetonsPollingOcr.get(cle) || 0) !== jeton) return;
      try {
        const reponse = await fetch(urlStatut, {
          method: "GET",
          headers: { "X-Requested-With": "fetch", "HX-Request": "true" },
        });
        if ((jetonsPollingOcr.get(cle) || 0) !== jeton) return;
        if (!reponse.ok) {
          throw new Error(`HTTP ${reponse.status}`);
        }
        const html = await reponse.text();
        const tmp = document.createElement("div");
        tmp.innerHTML = html;
        const marqueur = tmp.querySelector("[data-etape-rendue]");
        const etapeRendue = marqueur ? Number(marqueur.getAttribute("data-etape-rendue")) : 0;

        if (etapeRendue === 2) {
          arreterPollingOcr(conteneur);
          activerOnglet("panneau-pseudo");
          afficherRevueEtape2(html);
          return;
        }

        conteneur.innerHTML = html;
        if (conteneur.querySelector("[data-ocr-poll]")) {
          timersPollingOcr.set(cle, window.setTimeout(executerPoll, 1500));
        }
      } catch {
        if ((jetonsPollingOcr.get(cle) || 0) !== jeton) return;
        conteneur.innerHTML =
          '<div class="alerte alerte-erreur">Erreur de communication locale lors de la lecture du document scanné.</div>';
      }
    };

    timersPollingOcr.set(cle, window.setTimeout(executerPoll, 1200));
  };

  // Événements délégués sur champs dynamiques (cases entités, colonnes, mode clé, finalité)
  document.addEventListener("change", (evenement) => {
    const cible = evenement.target;
    if (!(cible instanceof HTMLElement)) return;

    if (cible instanceof HTMLInputElement && cible.name === "entites_conservees") {
      synchroniserPastillesEtCompteur();
      return;
    }

    if (cible instanceof HTMLInputElement && cible.hasAttribute("data-colonne-checkbox")) {
      const idx = cible.getAttribute("data-colonne-checkbox");
      if (idx !== null) synchroniserColonneTableur(idx, cible.checked);
      return;
    }

    if (cible instanceof HTMLInputElement && cible.hasAttribute("data-mode-cle-radio")) {
      synchroniserModeCle(cible.value);
      return;
    }

    if (cible instanceof HTMLSelectElement && cible.id === "filtre-categorie-entites") {
      appliquerFiltresEntites();
      return;
    }

    if (cible instanceof HTMLSelectElement && cible.hasAttribute("data-finalite-select")) {
      const idChamp = cible.getAttribute("data-finalite-select");
      const champLibre = idChamp ? document.getElementById(idChamp) : null;
      if (champLibre instanceof HTMLInputElement) {
        if (cible.value === "__autre__") {
          champLibre.value = "";
          champLibre.classList.remove("cache");
          champLibre.focus();
        } else {
          champLibre.value = cible.value;
          champLibre.classList.add("cache");
        }
      }
      return;
    }

    if (cible instanceof HTMLInputElement && cible.hasAttribute("data-memoriser-service")) {
      const idResp = cible.getAttribute("data-memoriser-service");
      const champResp = idResp ? document.getElementById(idResp) : null;
      try {
        if (cible.checked && champResp instanceof HTMLInputElement && champResp.value.trim()) {
          window.localStorage.setItem(CLE_SERVICE_MEMO, champResp.value.trim());
        } else if (!cible.checked) {
          window.localStorage.removeItem(CLE_SERVICE_MEMO);
        }
      } catch {
        // Aucun accès localStorage.
      }
      return;
    }

    if (
      evenement.target instanceof HTMLInputElement &&
      evenement.target.hasAttribute("data-toggle-surlignage")
    ) {
      const idApercu = evenement.target.getAttribute("data-toggle-surlignage");
      const feuille = idApercu ? document.getElementById(idApercu) : null;
      if (feuille) {
        feuille.classList.toggle("surlignage-actif", evenement.target.checked);
      }
      return;
    }

    if (
      evenement.target instanceof HTMLInputElement &&
      evenement.target.hasAttribute("data-filtre-diff")
    ) {
      const idZone = evenement.target.getAttribute("data-filtre-diff");
      const zone = idZone ? document.getElementById(idZone) : null;
      if (zone) {
        zone.classList.toggle("diff-seulement-modifs", evenement.target.checked);
      }
    }
  });

  document.addEventListener("input", (evenement) => {
    if (evenement.target instanceof HTMLTextAreaElement && evenement.target.id === "termes_manuels") {
      synchroniserPucesManuels();
      return;
    }
    if (
      evenement.target instanceof HTMLInputElement &&
      evenement.target.id === "filtre-recherche-entites"
    ) {
      appliquerFiltresEntites();
    }
  });

  // Clavier : empêcher Entrée dans la recherche de soumettre le formulaire,
  // et activer Entrée/Espace sur pastilles et en-têtes colonnes cliquables.
  document.addEventListener("keydown", (evenement) => {
    const cible = evenement.target;
    if (!(cible instanceof HTMLElement)) return;
    if (evenement.key === "Enter" && cible.id === "filtre-recherche-entites") {
      evenement.preventDefault();
      return;
    }
    if (evenement.key !== "Enter" && evenement.key !== " ") return;
    if (cible.matches(".surligne-entite[data-valeur-entite], [data-colonne-toggle]")) {
      evenement.preventDefault();
      cible.click();
    }
  });

  // Soumission hypermédia sans rechargement + confirmation d'arrêt en mode Desktop
  document.addEventListener("submit", async (evenement) => {
    const formulaire = evenement.target;
    if (!(formulaire instanceof HTMLFormElement)) return;
    if (formulaire.hasAttribute("data-confirmer-quitter")) {
      const confirme = window.confirm(
        "Fermer le Pseudonymisateur Local ? Les données temporaires en mémoire vive seront effacées."
      );
      if (!confirme) {
        evenement.preventDefault();
      }
      return;
    }
    const selecteurCible = formulaire.getAttribute("data-ajax-target");
    if (!selecteurCible) return;

    evenement.preventDefault();
    const zoneCible = document.querySelector(selecteurCible);
    if (!zoneCible) return;

    const donnees = new FormData(formulaire);
    let cleCandidate = cleSessionRapide;

    // Mémorisation optionnelle du service + préparation transactionnelle de la clé éphémère
    if (formulaire.id === "form-pseudonymiser") {
      // Compacter les exclusions dans un seul champ JSON (évite des milliers de champs sur gros docs).
      const exclues = Array.from(
        formulaire.querySelectorAll('input[name="entites_conservees"]')
      )
        .filter((cb) => cb instanceof HTMLInputElement && !cb.checked)
        .map((cb) => cb.value);
      donnees.delete("entites_conservees");
      donnees.set("valeurs_exclues_json", JSON.stringify(exclues));

      const caseMemo = document.getElementById("memoriser_service");
      const champResp = document.getElementById("responsable");
      try {
        if (
          caseMemo instanceof HTMLInputElement &&
          caseMemo.checked &&
          champResp instanceof HTMLInputElement &&
          champResp.value.trim()
        ) {
          window.localStorage.setItem(CLE_SERVICE_MEMO, champResp.value.trim());
        } else if (caseMemo instanceof HTMLInputElement && !caseMemo.checked) {
          window.localStorage.removeItem(CLE_SERVICE_MEMO);
        }
      } catch {
        // Aucun accès localStorage.
      }

      if (donnees.get("mode_cle") === "rapide") {
        cleCandidate = genererCleAleatoire(32);
        donnees.set("mot_de_passe", cleCandidate);
      } else {
        cleCandidate = null;
      }
    }

    if (
      formulaire.id === "form-restauration-inline" &&
      formulaire.getAttribute("data-mode-cle") === "rapide"
    ) {
      if (!cleSessionRapide) {
        zoneCible.innerHTML =
          '<div class="alerte alerte-erreur">La clé de session rapide a expiré. Veuillez relancer l\'étape 2.</div>';
        return;
      }
      donnees.set("mot_de_passe", cleSessionRapide);
    }

    const boutonSubmit = formulaire.querySelector('button[type="submit"]');
    const contenuInitial = boutonSubmit ? boutonSubmit.innerHTML : "";
    if (boutonSubmit) {
      boutonSubmit.disabled = true;
      boutonSubmit.textContent = "Traitement en cours...";
    }

    try {
      const reponse = await fetch(formulaire.action, {
        method: formulaire.method || "POST",
        body: donnees,
        headers: { "X-Requested-With": "fetch", "HX-Request": "true" },
      });
      if (!reponse.ok) {
        throw new Error(`HTTP ${reponse.status}`);
      }
      const html = await reponse.text();
      const tmp = document.createElement("div");
      tmp.innerHTML = html;
      const marqueur = tmp.querySelector("[data-etape-rendue]");
      const etapeRendue = marqueur ? Number(marqueur.getAttribute("data-etape-rendue")) : 0;

      if (selecteurCible === "#zone-revue") {
        if (etapeRendue === 2) {
          afficherRevueEtape2(html);
        } else {
          // Erreur de validation, PDF scanné ou suivi auto-OCR : garder l'Écran 1 intact.
          const zoneAlerte = document.getElementById("zone-alerte-parcours");
          if (zoneAlerte) {
            arreterPollingOcr(zoneAlerte);
            zoneAlerte.innerHTML = html;
            zoneAlerte.scrollIntoView({ behavior: "smooth", block: "nearest" });
            planifierPollingOcr(zoneAlerte);
          }
        }
      } else if (selecteurCible === "#zone-resultat-pseudo") {
        if (etapeRendue === 3) {
          cleSessionRapide = cleCandidate;
          zoneCible.innerHTML = html;
          etapeMaxAtteinte = 4;
          parcoursTermine = false;
          afficherEtape(3, true);
        } else {
          // Erreur en Étape 2 : garder les sélections et saisies intactes et afficher l'alerte.
          const zoneAlerte = document.getElementById("zone-alerte-parcours");
          if (zoneAlerte) {
            arreterPollingOcr(zoneAlerte);
            zoneAlerte.innerHTML = html;
            zoneAlerte.scrollIntoView({ behavior: "smooth", block: "nearest" });
          }
        }
      } else {
        arreterPollingOcr(zoneCible);
        zoneCible.innerHTML = html;
        if (selecteurCible === "#zone-resultat-restauration-inline" && etapeRendue === 4) {
          parcoursTermine = true;
          etapeMaxAtteinte = 4;
          mettreAJourFrise();
        }
        planifierPollingOcr(zoneCible);
        zoneCible.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    } catch {
      const msgReseau =
        '<div class="alerte alerte-erreur">Erreur de communication locale avec le serveur.</div>';
      if (selecteurCible === "#zone-revue" || selecteurCible === "#zone-resultat-pseudo") {
        const zoneAlerte = document.getElementById("zone-alerte-parcours");
        if (zoneAlerte) zoneAlerte.innerHTML = msgReseau;
      } else {
        zoneCible.innerHTML = msgReseau;
      }
    } finally {
      if (boutonSubmit) {
        boutonSubmit.disabled = false;
        boutonSubmit.innerHTML = contenuInitial;
      }
    }
  });

  // Délégation des actions sur boutons et éléments dynamiques
  document.addEventListener("click", async (evenement) => {
    const cibleOriginale = evenement.target;
    if (!(cibleOriginale instanceof Element)) return;

    // 0a. Navigation pas-à-pas via la frise ou les boutons de changement d'étape
    const btnFrise = cibleOriginale.closest("#frise-etapes [data-etape]");
    if (btnFrise) {
      const num = Number(btnFrise.getAttribute("data-etape"));
      if (num >= 1 && num <= etapeMaxAtteinte) {
        afficherEtape(num, true);
      }
      return;
    }

    const btnAllerEtape = cibleOriginale.closest("[data-aller-etape]");
    if (btnAllerEtape) {
      const num = Number(btnAllerEtape.getAttribute("data-aller-etape"));
      if (num >= 1 && num <= etapeMaxAtteinte) {
        afficherEtape(num, true);
      }
      return;
    }

    // 0b. Réinitialisation pour traiter un nouveau document
    const btnNouveau = cibleOriginale.closest("[data-nouveau-document]");
    if (btnNouveau) {
      if (btnNouveau.closest("#panneau-restauration")) {
        const formSolo = document.getElementById("form-restauration-solo");
        if (formSolo instanceof HTMLFormElement) formSolo.reset();
        actualiserDropzone("fichier_mapping");
        const zoneSolo = document.getElementById("zone-resultat-restauration");
        if (zoneSolo) zoneSolo.innerHTML = "";
        window.scrollTo({ top: 0, behavior: "smooth" });
      } else {
        reinitialiserParcours();
      }
      return;
    }

    // 0c. Auto-OCR depuis l'alerte PDF scanné (Étape 1)
    const btnOcrScan = cibleOriginale.closest("[data-lancer-ocr-scan]");
    if (btnOcrScan instanceof HTMLButtonElement) {
      const formAnalyser = document.getElementById("form-analyser");
      const zoneAlerte = document.getElementById("zone-alerte-parcours");
      const inputFichier = document.getElementById("fichier");
      if (
        !(formAnalyser instanceof HTMLFormElement) ||
        !(inputFichier instanceof HTMLInputElement) ||
        !inputFichier.files ||
        inputFichier.files.length === 0
      ) {
        if (zoneAlerte) {
          zoneAlerte.innerHTML =
            '<div class="alerte alerte-erreur">Veuillez sélectionner à nouveau votre PDF scanné ci-dessous.</div>';
        }
        return;
      }
      btnOcrScan.disabled = true;
      btnOcrScan.textContent = "Lecture du scan en cours...";
      try {
        const donnees = new FormData(formAnalyser);
        const reponse = await fetch("/ocr/analyser-scan", {
          method: "POST",
          body: donnees,
          headers: { "X-Requested-With": "fetch", "HX-Request": "true" },
        });
        if (!reponse.ok) {
          throw new Error(`HTTP ${reponse.status}`);
        }
        const html = await reponse.text();
        const tmp = document.createElement("div");
        tmp.innerHTML = html;
        const marqueur = tmp.querySelector("[data-etape-rendue]");
        const etapeRendue = marqueur ? Number(marqueur.getAttribute("data-etape-rendue")) : 0;
        if (etapeRendue === 2) {
          activerOnglet("panneau-pseudo");
          afficherRevueEtape2(html);
        } else if (zoneAlerte) {
          arreterPollingOcr(zoneAlerte);
          zoneAlerte.innerHTML = html;
          planifierPollingOcr(zoneAlerte);
        }
      } catch {
        if (zoneAlerte) {
          zoneAlerte.innerHTML =
            '<div class="alerte alerte-erreur">Erreur de communication locale lors du lancement de la lecture du scan.</div>';
        }
      }
      return;
    }

    // 0d. Transfert d'un Markdown OCRisé vers le Pseudonymiseur (Étape 2)
    const btnOcrVersPseudo = cibleOriginale.closest("[data-ocr-vers-pseudo]");
    if (btnOcrVersPseudo instanceof HTMLButtonElement) {
      const urlTransfert = btnOcrVersPseudo.getAttribute("data-ocr-vers-pseudo");
      if (!urlTransfert) return;
      const contenuInitial = btnOcrVersPseudo.innerHTML;
      btnOcrVersPseudo.disabled = true;
      btnOcrVersPseudo.textContent = "Analyse en cours...";
      try {
        const reponse = await fetch(urlTransfert, {
          method: "POST",
          headers: { "X-Requested-With": "fetch", "HX-Request": "true" },
        });
        if (!reponse.ok) {
          throw new Error(`HTTP ${reponse.status}`);
        }
        const html = await reponse.text();
        const tmp = document.createElement("div");
        tmp.innerHTML = html;
        const marqueur = tmp.querySelector("[data-etape-rendue]");
        const etapeRendue = marqueur ? Number(marqueur.getAttribute("data-etape-rendue")) : 0;
        if (etapeRendue === 2) {
          activerOnglet("panneau-pseudo");
          afficherRevueEtape2(html);
        } else {
          const zoneSuivi = document.getElementById("zone-suivi-ocr");
          if (zoneSuivi) zoneSuivi.innerHTML = html;
        }
      } catch {
        const zoneSuivi = document.getElementById("zone-suivi-ocr");
        if (zoneSuivi) {
          zoneSuivi.innerHTML =
            '<div class="alerte alerte-erreur">Erreur lors du transfert vers le pseudonymisateur.</div>';
        }
      } finally {
        btnOcrVersPseudo.disabled = false;
        btnOcrVersPseudo.innerHTML = contenuInitial;
      }
      return;
    }

    // 0e. Effacement immédiat d'un résultat OCR de la mémoire serveur
    const btnOcrPurger = cibleOriginale.closest("[data-ocr-purger]");
    if (btnOcrPurger instanceof HTMLButtonElement) {
      const urlPurge = btnOcrPurger.getAttribute("data-ocr-purger");
      const zoneSuivi = document.getElementById("zone-suivi-ocr");
      if (!urlPurge || !zoneSuivi) return;
      arreterPollingOcr(zoneSuivi);
      try {
        const reponse = await fetch(urlPurge, {
          method: "POST",
          headers: { "X-Requested-With": "fetch", "HX-Request": "true" },
        });
        if (!reponse.ok) {
          throw new Error(`HTTP ${reponse.status}`);
        }
        zoneSuivi.innerHTML = await reponse.text();
      } catch {
        zoneSuivi.innerHTML =
          '<div class="alerte alerte-erreur">Impossible d\'effacer le résultat de la mémoire.</div>';
      }
      return;
    }

    // 1. Clic sur une pastille surlignée dans l'aperçu document (Étape 2)
    const pastille = cibleOriginale.closest(".surligne-entite[data-valeur-entite]");
    if (pastille) {
      const sel = window.getSelection();
      if (sel && !sel.isCollapsed && sel.toString().trim().length > 0) return;
      const valeur = pastille.getAttribute("data-valeur-entite");
      if (valeur !== null) {
        const cases = Array.from(document.querySelectorAll('input[name="entites_conservees"]'));
        const correspondantes = cases.filter((cb) => cb.value === valeur);
        if (correspondantes.length > 0) {
          const nouvelEtat = !correspondantes[0].checked;
          correspondantes.forEach((cb) => {
            cb.checked = nouvelEtat;
          });
          synchroniserPastillesEtCompteur();
        }
      }
      return;
    }

    // 2. Clic sur un en-tête de colonne Excel (Étape 2 tableur)
    const thColonne = cibleOriginale.closest("[data-colonne-toggle]");
    if (thColonne) {
      const idx = thColonne.getAttribute("data-colonne-toggle");
      const cb = idx !== null ? document.querySelector(`input[data-colonne-checkbox="${idx}"]`) : null;
      if (idx !== null && cb instanceof HTMLInputElement) {
        synchroniserColonneTableur(idx, !cb.checked);
      }
      return;
    }

    // 3. Ajout du texte sélectionné à la souris aux termes manuels
    const btnAjouterSel = cibleOriginale.closest("[data-ajouter-selection]");
    if (btnAjouterSel) {
      const zone = document.getElementById("termes_manuels");
      if (zone instanceof HTMLTextAreaElement && selectionCourante) {
        const existants = zone.value
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.length > 0);
        const dejaPresent = existants.some(
          (t) => t.toLowerCase() === selectionCourante.toLowerCase()
        );
        if (!dejaPresent) {
          zone.value = existants.length > 0 ? `${existants.join("\n")}\n${selectionCourante}` : selectionCourante;
          synchroniserPucesManuels();
        }
        const barre = document.getElementById("barre-selection-manuel");
        if (barre) barre.classList.add("cache");
        selectionCourante = "";
        const sel = window.getSelection();
        if (sel) sel.removeAllRanges();
      }
      return;
    }

    // 4. Retrait d'une puce de terme manuel
    const btnRetirerManuel = cibleOriginale.closest("[data-retirer-manuel]");
    if (btnRetirerManuel) {
      const terme = btnRetirerManuel.getAttribute("data-retirer-manuel");
      const zone = document.getElementById("termes_manuels");
      if (zone instanceof HTMLTextAreaElement && terme !== null) {
        const restants = zone.value
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.length > 0 && l !== terme);
        zone.value = restants.join("\n");
        synchroniserPucesManuels();
      }
      return;
    }

    // 5. Générateur de mot de passe robuste en local
    const btnGenererMdp = cibleOriginale.closest("[data-generer-mdp]");
    if (btnGenererMdp) {
      const idChamp = btnGenererMdp.getAttribute("data-generer-mdp");
      const input = idChamp ? document.getElementById(idChamp) : null;
      if (input instanceof HTMLInputElement) {
        input.value = genererPhraseSecrete();
        input.type = "text";
        const btnOeilAssocie = document.querySelector(`[data-toggle-mdp="${idChamp}"]`);
        if (btnOeilAssocie) {
          btnOeilAssocie.classList.add("actif");
          btnOeilAssocie.setAttribute("aria-pressed", "true");
        }
        input.focus();
        input.select();
      }
      return;
    }

    const btnVider = cibleOriginale.closest("[data-vider-fichier]");
    if (btnVider) {
      evenement.preventDefault();
      evenement.stopPropagation();
      const idChamp = btnVider.getAttribute("data-vider-fichier");
      const input = idChamp ? document.getElementById(idChamp) : null;
      if (input instanceof HTMLInputElement) {
        input.value = "";
        actualiserDropzone(idChamp);
      }
      return;
    }

    const btnOeil = cibleOriginale.closest("[data-toggle-mdp]");
    if (btnOeil) {
      const idChamp = btnOeil.getAttribute("data-toggle-mdp");
      const input = idChamp ? document.getElementById(idChamp) : null;
      if (input instanceof HTMLInputElement) {
        const afficher = input.type === "password";
        input.type = afficher ? "text" : "password";
        btnOeil.classList.toggle("actif", afficher);
        btnOeil.setAttribute("aria-pressed", String(afficher));
      }
      return;
    }

    const btnVue = cibleOriginale.closest("[data-vue-cible]");
    if (btnVue) {
      const idCible = btnVue.getAttribute("data-vue-cible");
      const groupe = btnVue.closest("[data-groupe-vue]");
      if (idCible && groupe) {
        groupe.querySelectorAll("[data-vue-cible]").forEach((b) => {
          b.classList.remove("actif");
          b.setAttribute("aria-selected", "false");
        });
        groupe.querySelectorAll(".panneau-vue").forEach((p) => p.classList.remove("actif"));
        btnVue.classList.add("actif");
        btnVue.setAttribute("aria-selected", "true");
        const panneauCible = document.getElementById(idCible);
        if (panneauCible) panneauCible.classList.add("actif");
      }
      return;
    }

    const btnCopieRiche = cibleOriginale.closest("[data-copier-riche-id]");
    if (btnCopieRiche) {
      if (btnCopieRiche.classList.contains("btn-copie-ok")) return;
      const idApercu = btnCopieRiche.getAttribute("data-copier-riche-id");
      const idFallback = btnCopieRiche.getAttribute("data-copier-fallback-id");
      const apercu = idApercu ? document.getElementById(idApercu) : null;
      const champFallback = idFallback ? document.getElementById(idFallback) : null;
      const texteBrut =
        champFallback && "value" in champFallback
          ? champFallback.value
          : apercu
            ? apercu.innerText
            : "";

      if (apercu) {
        try {
          if (typeof ClipboardItem !== "undefined" && navigator.clipboard && navigator.clipboard.write) {
            const htmlWord = preparerHtmlPourWord(apercu);
            await navigator.clipboard.write([
              new ClipboardItem({
                "text/html": new Blob([htmlWord], { type: "text/html" }),
                "text/plain": new Blob([texteBrut], { type: "text/plain" }),
              }),
            ]);
          } else {
            await navigator.clipboard.writeText(texteBrut);
          }
          confirmerCopieBouton(btnCopieRiche, "Copié pour Word ✓");
        } catch {
          try {
            await navigator.clipboard.writeText(texteBrut);
            confirmerCopieBouton(btnCopieRiche, "Copié ✓");
          } catch {
            if (champFallback && "select" in champFallback) champFallback.select();
          }
        }
      }
      return;
    }

    const btnCopie = cibleOriginale.closest("[data-copier-id]");
    if (btnCopie) {
      if (btnCopie.classList.contains("btn-copie-ok")) return;
      const idCopie = btnCopie.getAttribute("data-copier-id");
      const champ = idCopie ? document.getElementById(idCopie) : null;
      if (champ && "value" in champ) {
        let texteACopier = champ.value;
        const idConsigne = btnCopie.getAttribute("data-consigne-id");
        const consigneTexte = btnCopie.getAttribute("data-consigne-texte");
        const caseConsigne = idConsigne ? document.getElementById(idConsigne) : null;
        if (
          consigneTexte &&
          caseConsigne instanceof HTMLInputElement &&
          caseConsigne.checked
        ) {
          texteACopier = `${consigneTexte}\n\n${texteACopier}`;
        }
        try {
          await navigator.clipboard.writeText(texteACopier);
          confirmerCopieBouton(btnCopie, "Copié ✓");
        } catch {
          champ.select();
        }
      }
      return;
    }

    const btnCases = cibleOriginale.closest("[data-basculer-entites]");
    if (btnCases) {
      const cocher = btnCases.getAttribute("data-basculer-entites") === "tous";
      document.querySelectorAll("tr.ligne-entite-revue:not(.cache)").forEach((tr) => {
        const cb = tr.querySelector('input[name="entites_conservees"]');
        if (cb instanceof HTMLInputElement) cb.checked = cocher;
      });
      synchroniserPastillesEtCompteur();
    }
  });
});
