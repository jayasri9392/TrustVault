const { sequelize } = require('../config/database');
const defineUser = require('./User');
const defineDocument = require('./Document');
const defineShare = require('./Share');
const defineAuditLog = require('./AuditLog');

const User = defineUser(sequelize);
const Document = defineDocument(sequelize);
const Share = defineShare(sequelize);
const AuditLog = defineAuditLog(sequelize);

User.hasMany(Document, {
  foreignKey: 'owner_id',
  as: 'ownedDocuments',
});
Document.belongsTo(User, {
  foreignKey: 'owner_id',
  as: 'owner',
});

Document.hasMany(Share, {
  foreignKey: 'document_id',
  as: 'shares',
  onDelete: 'CASCADE',
});
Share.belongsTo(Document, {
  foreignKey: 'document_id',
  as: 'document',
});

User.hasMany(Share, {
  foreignKey: 'user_id',
  as: 'receivedShares',
  onDelete: 'CASCADE',
});
Share.belongsTo(User, {
  foreignKey: 'user_id',
  as: 'recipient',
});

User.hasMany(AuditLog, {
  foreignKey: 'actor_id',
  as: 'actorAuditLogs',
});
AuditLog.belongsTo(User, {
  foreignKey: 'actor_id',
  as: 'actor',
});

User.hasMany(AuditLog, {
  foreignKey: 'target_user_id',
  as: 'targetAuditLogs',
});
AuditLog.belongsTo(User, {
  foreignKey: 'target_user_id',
  as: 'targetUser',
});

module.exports = {
  sequelize,
  User,
  Document,
  Share,
  AuditLog,
};
