<?php
declare(strict_types=1);

//<editor-fold desc="Preamble">
/**
 * EMMA(tm) : Electronic Mobility Management Applications
 * Copyright (c) 5T Torino, Regione Piemonte, Città Metropolitana di Torino
 *
 * SPDX-License-Identifier: EUPL-1.2
 * For full copyright and license information, please see the LICENSE.txt
 * Redistributions of files must retain the above copyright notice.
 *
 * @copyright Copyright (c) 5T - https://5t.torino.it
 * @link      https://emma.5t.torino.it
 * @author    Massimo INFUNTI - https://github.com/impronta48
 * @license   https://eupl.eu/1.2/it/ EUPL-1.2 license
 */
//</editor-fold>

namespace SecretField\Model\Behavior;

use ArrayObject;
use Cake\Collection\CollectionInterface;
use Cake\Datasource\EntityInterface;
use Cake\Event\EventInterface;
use Cake\ORM\Behavior;
use Cake\ORM\Query;
use SecretField\Crypto\SecretBoxCipher;

class SecretFieldBehavior extends Behavior
{
    protected $_defaultConfig = [
        'fields' => [],
        'key' => '',
        'prefix' => 'sf1$',
        'deterministic' => true,
        'failOpen' => false,
    ];

    private SecretBoxCipher $cipher;

    public function initialize(array $config): void
    {
        parent::initialize($config);

        $this->cipher = new SecretBoxCipher(
            (string)$this->getConfig('key'),
            (string)$this->getConfig('prefix'),
            (bool)$this->getConfig('deterministic'),
            (bool)$this->getConfig('failOpen')
        );
    }

    public function beforeSave(EventInterface $event, EntityInterface $entity, ArrayObject $options): void
    {
        foreach ((array)$this->getConfig('fields') as $field) {
            if (!$entity->isDirty($field)) {
                continue;
            }

            $value = $entity->get($field);
            if (!is_string($value) && $value !== null) {
                continue;
            }

            $entity->set($field, $this->cipher->encrypt($value));
        }
    }

    /**
     * Decrypt a single stored value using this behavior's configured cipher.
     *
     * Useful when a value bypasses the automatic beforeFind formatter — e.g. rows
     * eager-loaded through another table's query. Safe to call on already-decrypted
     * or null values (returned unchanged).
     *
     * @param string|null $value Stored (possibly encrypted) value.
     * @return string|null Decrypted value.
     */
    public function decryptValue(?string $value): ?string
    {
        return $this->cipher->decrypt($value);
    }

    public function beforeFind(EventInterface $event, Query $query, ArrayObject $options, bool $primary): void
    {
        $fields = (array)$this->getConfig('fields');

        $query->formatResults(function (CollectionInterface $results) use ($fields) {
            return $results->map(function ($row) use ($fields) {
                foreach ($fields as $field) {
                    if ($row instanceof EntityInterface) {
                        if (!$row->has($field)) {
                            continue;
                        }

                        $value = $row->get($field);
                        if (!is_string($value) && $value !== null) {
                            continue;
                        }

                        $row->set($field, $this->cipher->decrypt($value));
                        $row->setDirty($field, false);
                        continue;
                    }

                    if (is_array($row) && array_key_exists($field, $row)) {
                        $value = $row[$field];
                        if (!is_string($value) && $value !== null) {
                            continue;
                        }

                        $row[$field] = $this->cipher->decrypt($value);
                    }
                }

                return $row;
            });
        });
    }
}
