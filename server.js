const express = require("express")
const bcrypt = require("bcryptjs")
const session = require("express-session")
const multer = require("multer")
const cors = require("cors")
const crypto = require("crypto")
const fs = require("fs")
const path = require("path")

const app = express()
const PORT = Number(process.env.PORT) || 3000
const MASTER_USERNAME = "drax"
const OAUTH_HANDOFF_SECRET = process.env.OAUTH_HANDOFF_SECRET || "drxz-oauth-handoff-secret"

app.use(cors())
app.use(express.json())
app.use(express.urlencoded({ extended: true }))

app.use(session({
secret: "drxz-mods-secret",
resave: false,
saveUninitialized: false,
cookie: {
maxAge: 1000 * 60 * 60 * 24 * 7
}
}))

app.use(express.static(__dirname))
app.use("/uploads", express.static(path.join(__dirname, "uploads")))

const usersFile = "users.json"
const modsFile = "mods.json"
const commentsFile = "comments.json"
const ratingsFile = "ratings.json"
const favoritesFile = "favorites.json"
const followsFile = "follows.json"
const partnerSectionsFile = "partner-sections.json"
const partnerPostsFile = "partner-posts.json"

function readData(file) {
if (!fs.existsSync(file)) {
fs.writeFileSync(file, "[]")
}

return JSON.parse(fs.readFileSync(file, "utf8"))
}

function writeData(file, data) {
fs.writeFileSync(file, JSON.stringify(data, null, 2))
}

let users = readData(usersFile)
let mods = readData(modsFile)
let comments = readData(commentsFile)
let ratings = readData(ratingsFile)
let favorites = readData(favoritesFile)
let follows = readData(followsFile)
let partnerSections = readData(partnerSectionsFile)
let partnerPosts = readData(partnerPostsFile)

function normalizeUser(user) {
const isMaster = user.username === MASTER_USERNAME

return {
id: user.id,
username: user.username,
email: user.email,
password: user.password,
oauthAccounts: Array.isArray(user.oauthAccounts) ? user.oauthAccounts : [],
role: isMaster ? "master_admin" : (user.role || "user"),
canPost: typeof user.canPost === "boolean" ? user.canPost : isMaster,
profile: {
displayName: user.profile?.displayName || user.username,
bio: user.profile?.bio || "",
accentColor: user.profile?.accentColor || "#9c4dff",
avatarUrl: user.profile?.avatarUrl || "",
coverUrl: user.profile?.coverUrl || "",
discord: user.profile?.discord || "",
youtube: user.profile?.youtube || "",
location: user.profile?.location || ""
}
}
}

users = users.map(normalizeUser)
writeData(usersFile, users)

function nextId(collection) {
return collection.length ? Math.max(...collection.map(item => Number(item.id) || 0)) + 1 : 1
}

function getUserById(id) {
return users.find(user => user.id == id)
}

function getCurrentUser(req) {
return getUserById(req.session.userId)
}

function isAdminUser(user) {
return Boolean(user && (user.role === "admin" || user.role === "master_admin"))
}

function isPartnerUser(user) {
return Boolean(user && (user.role === "partner" || user.role === "admin" || user.role === "master_admin"))
}

function isMasterAdmin(user) {
return Boolean(user && user.role === "master_admin")
}

function canPostMods(user) {
return Boolean(user && (user.canPost || isAdminUser(user)))
}

function signOAuthPayload(payload) {
const ordered = Object.keys(payload).sort().reduce((acc, key) => {
acc[key] = payload[key]
return acc
}, {})

return crypto.createHmac("sha256", OAUTH_HANDOFF_SECRET).update(JSON.stringify(ordered)).digest("hex")
}

function signaturesMatch(received, expected) {
const receivedBuffer = Buffer.from(String(received || ""))
const expectedBuffer = Buffer.from(String(expected || ""))

if (receivedBuffer.length !== expectedBuffer.length) {
return false
}

return crypto.timingSafeEqual(receivedBuffer, expectedBuffer)
}

function findUserByOAuth(provider, providerId) {
return users.find(user => user.oauthAccounts.some(account => account.provider === provider && account.providerId === providerId))
}

function ensureOAuthAccount(user, provider, providerId) {
const exists = user.oauthAccounts.some(account => account.provider === provider && account.providerId === providerId)

if (!exists) {
user.oauthAccounts.push({ provider, providerId })
}
}

function getRatingsForMod(modId) {
return ratings.filter(rating => rating.modId == modId)
}

function getAverageForMod(modId) {
const modRatings = getRatingsForMod(modId)

if (!modRatings.length) {
return 0
}

const average = modRatings.reduce((sum, current) => sum + Number(current.rating || 0), 0) / modRatings.length
return Number(average.toFixed(1))
}

function getFavoriteCount(modId) {
return favorites.filter(favorite => favorite.modId == modId).length
}

function canonicalizeGame(game) {
const value = String(game || "").trim().toLowerCase()

if (value === "samp" || value === "gta-sa" || value === "gtasa" || value === "mta") {
return "gtasa"
}

return value
}

function matchesGame(modGame, requestedGame) {
return canonicalizeGame(modGame) === canonicalizeGame(requestedGame)
}

function enrichMod(mod) {
const author = getUserById(mod.user_id)
const modRatings = getRatingsForMod(mod.id)

return {
...mod,
username: author ? author.username : "autor",
authorDisplayName: author?.profile?.displayName || author?.username || "autor",
ratingAverage: getAverageForMod(mod.id),
ratingCount: modRatings.length,
favoriteCount: getFavoriteCount(mod.id)
}
}

function getProfileStats(userId) {
const userMods = mods.filter(mod => mod.user_id == userId)
const totalDownloads = userMods.reduce((sum, mod) => sum + Number(mod.downloads || 0), 0)
const allRatings = ratings.filter(rating => userMods.some(mod => mod.id == rating.modId))
const averageRating = allRatings.length
? allRatings.reduce((sum, current) => sum + Number(current.rating || 0), 0) / allRatings.length
: 0

return {
mods: userMods.length,
downloads: totalDownloads,
rating: Number(averageRating.toFixed(1)),
followers: follows.filter(follow => follow.followingId == userId).length,
following: follows.filter(follow => follow.followerId == userId).length,
favorites: favorites.filter(favorite => favorite.userId == userId).length
}
}

function sanitizeUser(user, viewer) {
const stats = getProfileStats(user.id)

return {
id: user.id,
username: user.username,
role: user.role,
canPost: user.canPost,
isPartner: isPartnerUser(user),
profile: user.profile,
stats,
isOwner: Boolean(viewer && viewer.id == user.id),
isFollowing: Boolean(viewer && follows.some(follow => follow.followerId == viewer.id && follow.followingId == user.id))
}
}

function searchUsers(query, viewer) {
const term = String(query || "").trim().toLowerCase()

return users
.filter(user => {
if (!term) {
return true
}

return [
user.username,
user.profile?.displayName,
user.profile?.bio,
user.profile?.location,
user.profile?.discord,
user.profile?.youtube
]
.filter(Boolean)
.some(value => String(value).toLowerCase().includes(term))
})
.map(user => sanitizeUser(user, viewer))
}

function ensureAuthenticated(req, res, next) {
const user = getCurrentUser(req)

if (!user) {
return res.status(401).json({ error: "Voce precisa estar logado" })
}

req.currentUser = user
next()
}

function ensureAdmin(req, res, next) {
const user = getCurrentUser(req)

if (!isAdminUser(user)) {
return res.status(403).json({ error: "Acesso negado" })
}

req.currentUser = user
next()
}

function ensureMasterAdmin(req, res, next) {
const user = getCurrentUser(req)

if (!isMasterAdmin(user)) {
return res.status(403).json({ error: "Somente o master admin pode fazer isso" })
}

req.currentUser = user
next()
}

const storage = multer.diskStorage({
destination: (req, file, cb) => {
cb(null, "uploads/")
},
filename: (req, file, cb) => {
cb(null, `${Date.now()}-${Math.round(Math.random() * 1e6)}${path.extname(file.originalname)}`)
}
})

const upload = multer({ storage })

app.post("/register", async (req, res) => {
const { username, email, password } = req.body

if (!username || !email || !password) {
return res.status(400).json({ error: "Preencha todos os campos" })
}

if (users.some(user => user.username.toLowerCase() === String(username).toLowerCase())) {
return res.status(400).json({ error: "Esse usuario ja existe" })
}

const hashed = await bcrypt.hash(password, 10)

const newUser = normalizeUser({
id: nextId(users),
username: String(username).trim(),
email: String(email).trim(),
password: hashed,
role: "user",
canPost: false,
profile: {}
})

users.push(newUser)
writeData(usersFile, users)

res.json({ message: "Conta criada com sucesso" })
})

app.post("/login", async (req, res) => {
const { username, password } = req.body
const user = users.find(item => item.username === username)

if (!user) {
return res.status(400).json({ error: "Usuario nao encontrado" })
}

if (!user.password || !String(user.password).startsWith("$2")) {
return res.status(400).json({ error: "Essa conta usa login social. Entre pelo provedor conectado." })
}

const valid = await bcrypt.compare(password, user.password)

if (!valid) {
return res.status(400).json({ error: "Senha incorreta" })
}

req.session.userId = user.id

res.json({
message: "Login realizado",
user: sanitizeUser(user, user)
})

app.post("/oauth/php-login", (req, res) => {
const { provider, providerId, email, displayName, avatarUrl, signature, timestamp } = req.body
const safeTimestamp = Number(timestamp)

if (!provider || !providerId || !email || !displayName || !signature || Number.isNaN(safeTimestamp)) {
return res.status(400).json({ error: "Payload OAuth invalido" })
}

if (Math.abs(Date.now() - safeTimestamp) > 1000 * 60 * 10) {
return res.status(400).json({ error: "Payload OAuth expirado" })
}

const payload = { provider, providerId, email, displayName, avatarUrl: avatarUrl || "", timestamp: safeTimestamp }
const expectedSignature = signOAuthPayload(payload)

if (!signaturesMatch(signature, expectedSignature)) {
return res.status(403).json({ error: "Assinatura OAuth invalida" })
}

let user = findUserByOAuth(provider, providerId)

if (!user) {
user = users.find(item => item.email.toLowerCase() === String(email).toLowerCase())
}

if (!user) {
const baseUsername = String(displayName).toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "") || `${provider}_user`
let username = baseUsername
let counter = 1

while (users.some(existingUser => existingUser.username === username)) {
counter += 1
username = `${baseUsername}_${counter}`
}

user = normalizeUser({
id: nextId(users),
username,
email: String(email).trim(),
password: "",
oauthAccounts: [{ provider, providerId }],
role: "user",
canPost: false,
profile: {
displayName: String(displayName).trim(),
avatarUrl: String(avatarUrl || "").trim()
}
})

users.push(user)
} else {
ensureOAuthAccount(user, provider, providerId)
if (displayName && !user.profile.displayName) {
user.profile.displayName = String(displayName).trim()
}
if (avatarUrl && !user.profile.avatarUrl) {
user.profile.avatarUrl = String(avatarUrl).trim()
}
}

writeData(usersFile, users)
req.session.userId = user.id

res.redirect("/")
})
})

app.get("/check-login", (req, res) => {
const user = getCurrentUser(req)

if (!user) {
return res.json({ logged: false, loggedIn: false })
}

res.json({
logged: true,
loggedIn: true,
username: user.username,
role: user.role,
id: user.id,
canPost: user.canPost,
user: sanitizeUser(user, user)
})
})

app.post("/logout", (req, res) => {
req.session.destroy(() => {
res.json({ message: "Logout realizado" })
})
})

app.post("/post-mod", ensureAuthenticated, upload.fields([
{ name: "file", maxCount: 1 },
{ name: "banner", maxCount: 1 }
]), (req, res) => {
if (!canPostMods(req.currentUser)) {
return res.status(403).json({ error: "Sua conta ainda nao tem permissao para postar mods" })
}

const { title, description, game, credits } = req.body
const modFile = req.files?.file?.[0]
const bannerFile = req.files?.banner?.[0]

if (!title || !description || !game || !modFile) {
return res.status(400).json({ error: "Preencha os campos obrigatorios" })
}

const newMod = {
id: nextId(mods),
title: String(title).trim(),
description: String(description).trim(),
game: canonicalizeGame(game),
credits: String(credits || "").trim(),
download_link: modFile.filename,
banner_link: bannerFile ? bannerFile.filename : "",
user_id: req.currentUser.id,
approved: isAdminUser(req.currentUser) ? 1 : 0,
downloads: 0,
created_at: new Date().toISOString()
}

mods.push(newMod)
writeData(modsFile, mods)

res.json({
message: newMod.approved ? "Mod publicado com sucesso" : "Mod enviado para aprovacao",
mod: enrichMod(newMod)
})
})

app.get("/mods/:game", (req, res) => {
const game = canonicalizeGame(req.params.game)
const query = String(req.query.q || "").trim().toLowerCase()

const approvedMods = mods
.filter(mod => matchesGame(mod.game, game) && mod.approved)
.map(enrichMod)
.filter(mod => {
if (!query) {
return true
}

return [mod.title, mod.description, mod.username, mod.authorDisplayName, mod.credits]
.filter(Boolean)
.some(value => String(value).toLowerCase().includes(query))
})
.sort((a, b) => new Date(b.created_at) - new Date(a.created_at))

res.json(approvedMods)
})

app.get("/mod/:id", (req, res) => {
const mod = mods.find(item => item.id == req.params.id)
const currentUser = getCurrentUser(req)

if (!mod) {
return res.status(404).json({ error: "Mod nao encontrado" })
}

if (!mod.approved && !isAdminUser(currentUser) && currentUser?.id != mod.user_id) {
return res.status(403).json({ error: "Esse mod ainda nao foi aprovado" })
}

res.json(enrichMod(mod))
})

app.get("/popular-mods", (req, res) => {
const sorted = [...mods]
.filter(mod => mod.approved)
.map(enrichMod)
.sort((a, b) => (b.downloads || 0) - (a.downloads || 0))
.slice(0, 6)

res.json(sorted)
})

app.get("/ranking", (req, res) => {
const ranked = [...mods]
.filter(mod => mod.approved)
.map(enrichMod)
.sort((a, b) => {
if ((b.downloads || 0) !== (a.downloads || 0)) {
return (b.downloads || 0) - (a.downloads || 0)
}

return (b.favoriteCount || 0) - (a.favoriteCount || 0)
})

res.json(ranked)
})

app.get("/explore", (req, res) => {
const viewer = getCurrentUser(req)
const query = String(req.query.q || "").trim().toLowerCase()
const type = String(req.query.type || "all").trim().toLowerCase()
const game = canonicalizeGame(req.query.game || "all")
const sort = String(req.query.sort || "recent").trim().toLowerCase()

let modsResults = mods
.filter(mod => mod.approved)
.map(enrichMod)
.filter(mod => {
if (game && game !== "all" && canonicalizeGame(mod.game) !== game) {
return false
}

if (!query) {
return true
}

return [
mod.title,
mod.description,
mod.username,
mod.authorDisplayName,
mod.credits,
mod.game
]
.filter(Boolean)
.some(value => String(value).toLowerCase().includes(query))
})

if (sort === "popular") {
modsResults.sort((a, b) => (b.downloads || 0) - (a.downloads || 0))
} else if (sort === "rating") {
modsResults.sort((a, b) => (b.ratingAverage || 0) - (a.ratingAverage || 0))
} else {
modsResults.sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
}

let profilesResults = searchUsers(query, viewer)

profilesResults.sort((a, b) => {
const followersDiff = (b.stats?.followers || 0) - (a.stats?.followers || 0)
if (followersDiff !== 0) {
return followersDiff
}

return (b.stats?.mods || 0) - (a.stats?.mods || 0)
})

if (type === "mods") {
profilesResults = []
}

if (type === "profiles") {
modsResults = []
}

res.json({
query,
filters: {
type,
game: game || "all",
sort
},
counts: {
mods: modsResults.length,
profiles: profilesResults.length
},
mods: modsResults,
profiles: profilesResults
})
})

app.get("/download/:file", (req, res) => {
const filename = path.basename(req.params.file)
const filePath = path.join(__dirname, "uploads", filename)

if (!fs.existsSync(filePath)) {
return res.status(404).send("Arquivo nao encontrado")
}

const mod = mods.find(item => item.download_link === filename)

if (mod) {
mod.downloads = Number(mod.downloads || 0) + 1
writeData(modsFile, mods)
}

res.download(filePath)
})

app.get("/comments/:modId", (req, res) => {
const modComments = comments
.filter(comment => comment.modId == req.params.modId)
.sort((a, b) => new Date(b.date) - new Date(a.date))

res.json(modComments)
})

app.post("/comment", ensureAuthenticated, (req, res) => {
const { modId, text } = req.body

if (!modId || !String(text || "").trim()) {
return res.status(400).json({ error: "Comentario invalido" })
}

const newComment = {
id: nextId(comments),
modId: String(modId),
userId: req.currentUser.id,
username: req.currentUser.profile.displayName || req.currentUser.username,
text: String(text).trim(),
date: new Date().toISOString()
}

comments.push(newComment)
writeData(commentsFile, comments)

res.json({ message: "Comentario enviado" })
})

app.get("/ratings/:modId", (req, res) => {
const modRatings = getRatingsForMod(req.params.modId)
const currentUser = getCurrentUser(req)
const ownRating = currentUser ? modRatings.find(rating => rating.userId == currentUser.id) : null

res.json({
average: getAverageForMod(req.params.modId),
count: modRatings.length,
myRating: ownRating ? ownRating.rating : null
})
})

app.post("/rate", ensureAuthenticated, (req, res) => {
const { modId, rating } = req.body
const parsedRating = Number(rating)

if (!modId || Number.isNaN(parsedRating) || parsedRating < 1 || parsedRating > 5) {
return res.status(400).json({ error: "Avaliacao invalida" })
}

const existing = ratings.find(item => item.modId == modId && item.userId == req.currentUser.id)

if (existing) {
existing.rating = parsedRating
} else {
ratings.push({
id: nextId(ratings),
modId: String(modId),
userId: req.currentUser.id,
rating: parsedRating
})
}

writeData(ratingsFile, ratings)

res.json({ message: "Avaliacao enviada" })
})

app.post("/favorite", ensureAuthenticated, (req, res) => {
const { modId } = req.body

if (!modId) {
return res.status(400).json({ error: "Mod invalido" })
}

const existing = favorites.find(favorite => favorite.userId == req.currentUser.id && favorite.modId == modId)

if (existing) {
favorites = favorites.filter(favorite => favorite.id != existing.id)
writeData(favoritesFile, favorites)
return res.json({ message: "Favorito removido", active: false })
}

favorites.push({
id: nextId(favorites),
userId: req.currentUser.id,
modId: String(modId)
})

writeData(favoritesFile, favorites)

res.json({ message: "Favorito adicionado", active: true })
})

app.get("/favorites", ensureAuthenticated, (req, res) => {
const favs = favorites
.filter(favorite => favorite.userId == req.currentUser.id)
.map(favorite => mods.find(mod => mod.id == favorite.modId))
.filter(Boolean)
.map(enrichMod)

res.json(favs)
})

app.post("/follow/:id", ensureAuthenticated, (req, res) => {
const targetId = String(req.params.id)

if (req.currentUser.id == targetId) {
return res.status(400).json({ error: "Voce nao pode seguir a si mesmo" })
}

const targetUser = getUserById(targetId)

if (!targetUser) {
return res.status(404).json({ error: "Usuario nao encontrado" })
}

const existing = follows.find(follow => follow.followerId == req.currentUser.id && follow.followingId == targetId)

if (existing) {
follows = follows.filter(follow => follow.id != existing.id)
writeData(followsFile, follows)
return res.json({ message: "Deixou de seguir", active: false })
}

follows.push({
id: nextId(follows),
followerId: req.currentUser.id,
followingId: Number(targetId)
})

writeData(followsFile, follows)

res.json({ message: "Agora voce esta seguindo esse perfil", active: true })
})

app.get("/followers/:id", (req, res) => {
const targetId = req.params.id
const items = follows
.filter(follow => follow.followingId == targetId)
.map(follow => getUserById(follow.followerId))
.filter(Boolean)
.map(user => sanitizeUser(user, getCurrentUser(req)))

res.json(items)
})

app.get("/following/:id", (req, res) => {
const targetId = req.params.id
const items = follows
.filter(follow => follow.followerId == targetId)
.map(follow => getUserById(follow.followingId))
.filter(Boolean)
.map(user => sanitizeUser(user, getCurrentUser(req)))

res.json(items)
})

app.get("/user/:id", (req, res) => {
const user = getUserById(req.params.id)
const viewer = getCurrentUser(req)

if (!user) {
return res.status(404).json({ error: "Usuario nao encontrado" })
}

const userMods = mods
.filter(mod => mod.user_id == user.id && (mod.approved || isAdminUser(viewer) || viewer?.id == user.id))
.map(enrichMod)
.sort((a, b) => new Date(b.created_at) - new Date(a.created_at))

const favoritesPreview = favorites
.filter(favorite => favorite.userId == user.id)
.map(favorite => mods.find(mod => mod.id == favorite.modId && mod.approved))
.filter(Boolean)
.map(enrichMod)
.slice(0, 6)

res.json({
...sanitizeUser(user, viewer),
mods: userMods,
favorites: favoritesPreview
})
})

function enrichPartnerSection(section) {
return {
...section,
postsCount: partnerPosts.filter(post => post.sectionId == section.id && post.approved !== false).length
}
}

function enrichPartnerPost(post) {
const author = getUserById(post.userId)

return {
...post,
authorUsername: author?.username || "parceiro",
authorDisplayName: author?.profile?.displayName || author?.username || "parceiro",
authorRole: author?.role || "partner"
}
}

app.get("/partnership/overview", (req, res) => {
const viewer = getCurrentUser(req)
const sections = partnerSections.filter(section => section.active !== false).map(enrichPartnerSection)
const posts = partnerPosts
.filter(post => post.approved !== false)
.map(enrichPartnerPost)
.sort((a, b) => new Date(b.created_at) - new Date(a.created_at))

res.json({
viewer: viewer ? sanitizeUser(viewer, viewer) : null,
sections,
posts
})
})

app.post("/partnership/posts", ensureAuthenticated, (req, res) => {
if (!isPartnerUser(req.currentUser)) {
return res.status(403).json({ error: "Somente parceiros e administradores podem publicar nessa area" })
}

const { sectionId, title, description, discordUrl, websiteUrl, youtubeUrl, ctaLabel } = req.body
const section = partnerSections.find(item => item.id == sectionId && item.active !== false)

if (!section) {
return res.status(400).json({ error: "Secao de parceria invalida" })
}

if (!title || !description) {
return res.status(400).json({ error: "Preencha titulo e descricao" })
}

const newPost = {
id: nextId(partnerPosts),
sectionId: section.id,
userId: req.currentUser.id,
title: String(title).trim(),
description: String(description).trim(),
discordUrl: String(discordUrl || "").trim(),
websiteUrl: String(websiteUrl || "").trim(),
youtubeUrl: String(youtubeUrl || "").trim(),
ctaLabel: String(ctaLabel || "Abrir link").trim(),
approved: true,
created_at: new Date().toISOString()
}

partnerPosts.push(newPost)
writeData(partnerPostsFile, partnerPosts)

res.json({ message: "Conteudo de parceria publicado", post: enrichPartnerPost(newPost) })
})

app.post("/profile/customize", ensureAuthenticated, upload.fields([
{ name: "avatar", maxCount: 1 },
{ name: "cover", maxCount: 1 }
]), (req, res) => {
const { displayName, bio, accentColor, avatarUrl, coverUrl, discord, youtube, location } = req.body
const avatarFile = req.files?.avatar?.[0]
const coverFile = req.files?.cover?.[0]

req.currentUser.profile = {
displayName: String(displayName || req.currentUser.username).trim().slice(0, 40) || req.currentUser.username,
bio: String(bio || "").trim().slice(0, 300),
accentColor: String(accentColor || "#9c4dff").trim() || "#9c4dff",
avatarUrl: avatarFile ? `/uploads/${avatarFile.filename}` : String(avatarUrl || req.currentUser.profile.avatarUrl || "").trim(),
coverUrl: coverFile ? `/uploads/${coverFile.filename}` : String(coverUrl || req.currentUser.profile.coverUrl || "").trim(),
discord: String(discord || "").trim().slice(0, 80),
youtube: String(youtube || "").trim().slice(0, 120),
location: String(location || "").trim().slice(0, 60)
}

users = users.map(user => user.id == req.currentUser.id ? req.currentUser : user)
writeData(usersFile, users)

res.json({
message: "Perfil atualizado com sucesso",
user: sanitizeUser(req.currentUser, req.currentUser)
})
})

app.get("/admin/overview", ensureAdmin, (req, res) => {
const pendingMods = mods.filter(mod => !mod.approved).map(enrichMod)
const usersList = users.map(user => sanitizeUser(user, req.currentUser))
const modsList = mods.map(enrichMod).sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
const partnership = {
sections: partnerSections.map(enrichPartnerSection),
posts: partnerPosts.map(enrichPartnerPost).sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
}

res.json({
viewer: sanitizeUser(req.currentUser, req.currentUser),
stats: {
users: users.length,
mods: mods.length,
pendingMods: pendingMods.length,
downloads: mods.reduce((sum, mod) => sum + Number(mod.downloads || 0), 0),
partners: users.filter(user => user.role === "partner").length
},
pendingMods,
users: usersList,
mods: modsList,
partnership
})
})

app.post("/admin/approve/:id", ensureAdmin, (req, res) => {
const mod = mods.find(item => item.id == req.params.id)

if (!mod) {
return res.status(404).json({ error: "Mod nao encontrado" })
}

mod.approved = 1
writeData(modsFile, mods)

res.json({ message: "Mod aprovado", mod: enrichMod(mod) })
})

app.post("/admin/reject/:id", ensureAdmin, (req, res) => {
const mod = mods.find(item => item.id == req.params.id)

if (!mod) {
return res.status(404).json({ error: "Mod nao encontrado" })
}

mod.approved = 0
writeData(modsFile, mods)

res.json({ message: "Mod marcado como nao aprovado", mod: enrichMod(mod) })
})

app.put("/admin/mod/:id", ensureAdmin, (req, res) => {
const mod = mods.find(item => item.id == req.params.id)

if (!mod) {
return res.status(404).json({ error: "Mod nao encontrado" })
}

const { title, description, credits, game } = req.body

mod.title = String(title || mod.title).trim()
mod.description = String(description || mod.description).trim()
mod.credits = String(credits || mod.credits || "").trim()
mod.game = canonicalizeGame(game || mod.game)

writeData(modsFile, mods)

res.json({ message: "Mod atualizado", mod: enrichMod(mod) })
})

app.delete("/admin/delete/:id", ensureAdmin, (req, res) => {
mods = mods.filter(mod => mod.id != req.params.id)
comments = comments.filter(comment => comment.modId != req.params.id)
ratings = ratings.filter(rating => rating.modId != req.params.id)
favorites = favorites.filter(favorite => favorite.modId != req.params.id)

writeData(modsFile, mods)
writeData(commentsFile, comments)
writeData(ratingsFile, ratings)
writeData(favoritesFile, favorites)

res.json({ message: "Mod excluido" })
})

app.patch("/admin/users/:id/post-access", ensureAdmin, (req, res) => {
const target = getUserById(req.params.id)

if (!target) {
return res.status(404).json({ error: "Usuario nao encontrado" })
}

target.canPost = Boolean(req.body.canPost)
writeData(usersFile, users)

res.json({ message: "Permissao de postagem atualizada", user: sanitizeUser(target, req.currentUser) })
})

app.patch("/master/users/:id/role", ensureMasterAdmin, (req, res) => {
const target = getUserById(req.params.id)
const role = String(req.body.role || "user")

if (!target) {
return res.status(404).json({ error: "Usuario nao encontrado" })
}

if (target.username === MASTER_USERNAME) {
return res.status(400).json({ error: "A conta master admin nao pode ser alterada" })
}

if (!["user", "admin", "partner"].includes(role)) {
return res.status(400).json({ error: "Cargo invalido" })
}

target.role = role
writeData(usersFile, users)

res.json({ message: "Cargo atualizado", user: sanitizeUser(target, req.currentUser) })
})

app.post("/master/partner-sections", ensureMasterAdmin, (req, res) => {
const { title, description } = req.body

if (!title) {
return res.status(400).json({ error: "Titulo da secao obrigatorio" })
}

const section = {
id: nextId(partnerSections),
title: String(title).trim(),
description: String(description || "").trim(),
active: true,
created_at: new Date().toISOString()
}

partnerSections.push(section)
writeData(partnerSectionsFile, partnerSections)

res.json({ message: "Secao de parceria criada", section: enrichPartnerSection(section) })
})

app.patch("/master/partner-sections/:id", ensureMasterAdmin, (req, res) => {
const section = partnerSections.find(item => item.id == req.params.id)

if (!section) {
return res.status(404).json({ error: "Secao nao encontrada" })
}

section.title = String(req.body.title || section.title).trim()
section.description = String(req.body.description || section.description || "").trim()
if (typeof req.body.active === "boolean") {
section.active = req.body.active
}

writeData(partnerSectionsFile, partnerSections)

res.json({ message: "Secao de parceria atualizada", section: enrichPartnerSection(section) })
})

app.listen(PORT, () => {
console.log(`Server rodando em http://localhost:${PORT}`)
})
